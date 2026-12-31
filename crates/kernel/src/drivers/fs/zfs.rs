//! OpenZFS (`Elysia-ZFS`) VFS filesystem driver (`ZFS-M3b` / `ZFS-M3c`).
//!
//! Bridges `elysia-zfs`'s `#![no_std]` + `#![forbid(unsafe_code)]` pool/DMU/ZPL
//! stack to Elysia's `elysia_lib::fs::{Filesystem, Inode, BlockDevice}` VFS
//! traits, enabling live read-write kernel mounting of OpenZFS pools
//! (`--rootfs=zfs`, `mount -t zfs`, `--automount=/zfs,zfs`, and secondary ZFS
//! disk auto-mount) with Copy-on-Write TXG commits.

mod vdev;

#[cfg(target_arch = "x86_64")]
use alloc::collections::BTreeMap;
use alloc::{
    boxed::Box,
    string::String,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use async_trait::async_trait;
use core::{
    any::Any,
    future::Future,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
    time::Duration,
};
use elysia_lib::{
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
    fs::{
        BlockDevice as VfsBlockDevice, DirStream, Dirent, FileType, Filesystem, Inode, InodeId,
        SimpleDirStream,
        attr::{FileAttr, FilePermissions},
        blk::buffer::BlockBuffer,
        pathbuf::PathBuf,
        stats::FilesystemStats,
    },
    proc::ids::{Gid, Uid},
};
use elysia_zfs::{
    BLOCK_ARC_DEFAULT_CAPACITY, BLOCK_ARC_MAX_CACHED_READ, BLOCK_ARC_METADATA_THRESHOLD,
    BLOCK_ARC_PAGE_SIZE, BlockArcCache, BlockDevice as ZfsBlockDevice,
    BlockDeviceMut as ZfsBlockDeviceMut, DatasetKey, OpenedDataset, ScalarAccel, ZfsDatasetWriter,
    ZfsError, ZplFilesystem, ZplNodeType, ZplStat,
};
use log::{info, warn};

use crate::{arch::ArchImpl, drivers::Driver, fs::FilesystemDriver, sync::SpinLock};

/// Linux `ZFS_SUPER_MAGIC` (`statfs(2)`).
pub const ZFS_SUPER_MAGIC: u64 = 0x2FC1_2FC1;

const CACHE_BLOCK_SIZE: usize = BLOCK_ARC_PAGE_SIZE;
const TRUNCATE_ZERO_CHUNK: usize = 64 * 1024;
/// Maximum file bytes preserved on a shrinking `truncate`, bounded by `ZfsDatasetWriter::create_file`.
const MAX_ZFS_TRUNCATE_KEEP_BYTES: usize = 384 * 1024;

static MOUNTED_ZFS: SpinLock<Vec<Weak<ZfsMountState>>> = SpinLock::new(Vec::new());

/// Wrapping-key material delivered through `ZFS_IOC_LOAD_KEY`, keyed by encryption root.
/// Wrapping-key material delivered through `ZFS_IOC_LOAD_KEY`, keyed by encryption root.
static LOADED_KEYS: SpinLock<elysia_zfs_ioctl::dispatch::LoadedKeyStore> =
    SpinLock::new(elysia_zfs_ioctl::dispatch::LoadedKeyStore::new());

type LoadedKey = elysia_zfs_ioctl::dispatch::LoadedKey;

fn loaded_key_for(dataset: &str) -> Option<(&str, LoadedKey)> {
    LOADED_KEYS.lock_save_irq().key_for(dataset)
}

fn mark_key_authenticated(root: &str, tried: &LoadedKey) {
    LOADED_KEYS.lock_save_irq().mark_authenticated(root, tried);
}

fn evict_unauthenticated_key(root: &str, tried: &LoadedKey) {
    LOADED_KEYS
        .lock_save_irq()
        .evict_unauthenticated(root, tried);
}

/// Probes runtime CPU SIMD capabilities for ZFS checksum and crypto acceleration.
///
/// Uses integer `CPUID` + `XGETBV` only (safe on soft-float `x86_64-unknown-none`)
/// and returns [`elysia_zfs_simd::CpuSimdCaps::scalar()`] on non-`x86_64` targets.
/// Invoking SIMD paths inside the kernel still requires an active preempt-disabled
/// `KernelFpuGuard`; callers without one must pass `None` to [`with_zfs_accel`].
pub fn probe_zfs_accel_caps() -> elysia_zfs_simd::CpuSimdCaps {
    elysia_zfs_simd::CpuSimdCaps::detect()
}

/// Runs `f` with a lifetime-guarded ZFS accelerator backend bound to `guard`.
///
/// Fails closed to portable scalar execution whenever `guard` is `None`.
pub fn with_zfs_accel<R>(
    guard: Option<&elysia_zfs_simd::FpuGuardToken<'_>>,
    f: impl FnOnce(&elysia_zfs_simd::GuardedSimdAccel<'_>) -> R,
) -> R {
    let accel = elysia_zfs_simd::GuardedSimdAccel::from_optional_guard(
        elysia_zfs_simd::CpuSimdCaps::detect(),
        guard,
    );
    f(&accel)
}

/// Flushes any dirty Copy-on-Write TXGs across all live mounted ZFS instances.
pub fn sync_all_mounted_zfs() {
    let states: Vec<Arc<ZfsMountState>> = {
        let mut mounts = MOUNTED_ZFS.lock_save_irq();
        mounts.retain(|w| w.strong_count() > 0);
        mounts.iter().filter_map(Weak::upgrade).collect()
    };
    for state in states {
        if let Err(err) = state.flush_if_dirty() {
            warn!("zfs: failed to flush dirty TXG on shutdown: {err}");
        }
    }
}

fn active_zfs_mounts() -> Vec<Arc<ZfsMountState>> {
    let mut mounts = MOUNTED_ZFS.lock_save_irq();
    mounts.retain(|w| w.strong_count() > 0);
    mounts.iter().filter_map(Weak::upgrade).collect()
}

struct MountHandle(Arc<ZfsMountState>);

impl elysia_zfs_ioctl::dispatch::MountAccess<SharedZfsDev> for MountHandle {
    fn pool_name(&self) -> &str {
        &self.0.pool_name
    }

    fn dev(&self) -> &SharedZfsDev {
        &self.0.dev
    }

    fn open_pool(&self) -> core::result::Result<elysia_zfs::ZfsPool<SharedZfsDev>, ZfsError> {
        self.0.dev.open_pool()
    }

    fn creation_txg(&self) -> u64 {
        self.0.rw.lock_save_irq().dataset.dsl_dataset.creation_txg
    }

    fn is_encrypted_under(&self, root: &str) -> bool {
        let rw = self.0.rw.lock_save_irq();
        rw.dataset.crypt_key.is_some()
            && elysia_zfs_ioctl::dispatch::is_same_or_descendant(&rw.dataset.name, root)
    }

    fn flush_if_dirty(
        &self,
    ) -> core::result::Result<(), elysia_zfs_ioctl::dispatch::DispatchError> {
        self.0
            .flush_if_dirty()
            .map_err(|_| elysia_zfs_ioctl::dispatch::DispatchError::FlushFailed)
    }

    fn with_rw<R>(
        &self,
        flush: bool,
        f: impl FnOnce(u64, &mut Option<ZfsDatasetWriter<SharedZfsDev, ScalarAccel>>) -> R,
    ) -> core::result::Result<R, elysia_zfs_ioctl::dispatch::DispatchError> {
        let mut rw = self.0.rw.lock_save_irq();
        if flush && self.0.flush_locked(&mut rw).is_err() {
            return Err(elysia_zfs_ioctl::dispatch::DispatchError::FlushFailed);
        }
        let txg = rw.dataset.dsl_dataset.creation_txg;
        Ok(f(txg, &mut rw.writer))
    }

    fn with_scan(
        &self,
        mode: elysia_zfs_ioctl::ScanMode,
        f: impl FnOnce(bool, u64, &mut SharedZfsDev) -> elysia_zfs_ioctl::dispatch::IoctlOutcome,
    ) -> core::result::Result<
        elysia_zfs_ioctl::dispatch::IoctlOutcome,
        elysia_zfs_ioctl::dispatch::DispatchError,
    > {
        let mut rw = self.0.rw.lock_save_irq();
        self.0
            .flush_locked(&mut rw)
            .map_err(|_| elysia_zfs_ioctl::dispatch::DispatchError::FlushFailed)?;
        let can_repair = rw.writer.is_some();
        let creation_txg = rw.dataset.dsl_dataset.creation_txg;
        Ok(self.0.dev.scan(mode, can_repair, |repair| {
            if repair && !can_repair {
                return (elysia_zfs_ioctl::ReplyStatus::ReadOnly, 0, 0, 0);
            }
            let mut dev = self.0.dev.clone();
            f(repair, creation_txg, &mut dev)
        }))
    }
}

/// Dispatches one packed `/dev/zfs` `DevZfsTransportCodec` frame against live
/// mounted `Elysia-ZFS` instances and returns `(encoded_reply, reply)`.
pub fn handle_zfs_ioctl_envelope(raw: &[u8]) -> Result<(Vec<u8>, elysia_zfs_ioctl::ZfsIoctlReply)> {
    let mounts: Vec<MountHandle> = active_zfs_mounts().into_iter().map(MountHandle).collect();
    match elysia_zfs_ioctl::dispatch::dispatch_zfs_ioctl_envelope(
        raw,
        &mounts,
        |ds| loaded_key_for(ds).map(|(_, k)| k),
        |name| LOADED_KEYS.lock_save_irq().contains_key(name),
        |name, key| {
            let mut keys = LOADED_KEYS.lock_save_irq();
            if keys.contains_key(&name) {
                return false;
            }
            keys.insert(name, key);
            true
        },
        |name| LOADED_KEYS.lock_save_irq().remove(name).is_some(),
    ) {
        Ok(res) => Ok(res),
        Err(elysia_zfs_ioctl::dispatch::DispatchError::FlushFailed) => {
            Err(KernelError::Fs(FsError::Io))
        }
        Err(_) => Err(KernelError::InvalidValue),
    }
}

fn poll_sync_block<F: Future<Output = Result<()>>>(fut: F) -> Result<()> {
    fn raw_clone(ptr: *const ()) -> RawWaker {
        RawWaker::new(ptr, &VTABLE)
    }
    fn raw_noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(raw_clone, raw_noop, raw_noop, raw_noop);

    // SAFETY: The vtable methods never dereference the null data pointer.
    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = core::pin::pin!(fut);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(res) => res,
        Poll::Pending => Err(KernelError::TryAgain),
    }
}

fn zfs_err_to_kernel(err: ZfsError) -> KernelError {
    // Only return `KernelError` variants explicitly mapped in `kern_err_to_syscall`
    // so syscall exits never hit the fallback `todo!`.
    match err {
        ZfsError::PathNotFound | ZfsError::DatasetNotFound | ZfsError::SnapshotNotFound => {
            FsError::NotFound.into()
        }
        ZfsError::NotADirectory => FsError::NotADirectory.into(),
        ZfsError::NotARegularFile => FsError::IsADirectory.into(),
        ZfsError::NotASymlink => KernelError::InvalidValue,
        ZfsError::SymlinkLoop => FsError::Loop.into(),
        ZfsError::AlreadyExists => FsError::AlreadyExists.into(),
        ZfsError::DirectoryNotEmpty => FsError::DirectoryNotEmpty.into(),
        ZfsError::OutOfBounds { .. } => FsError::InvalidInput.into(),
        ZfsError::NoSpace => KernelError::NoMemory,
        ZfsError::ReadOnlyDataset => FsError::ReadOnlyFilesystem.into(),
        ZfsError::IoError(_)
        | ZfsError::ChecksumMismatch { .. }
        | ZfsError::BadEckMagic(_)
        | ZfsError::AllDvasFailed
        | ZfsError::NoValidLabel
        | ZfsError::NoValidUberblock
        | ZfsError::RaidzReconstructionFailed => FsError::Io.into(),
        ZfsError::MissingEncryptionKey | ZfsError::MacVerificationFailed => {
            FsError::PermissionDenied.into()
        }
        _ => FsError::InvalidInput.into(),
    }
}

struct ElysiaZfsBlockAdapter {
    buf: BlockBuffer<ArchImpl>,
    size_bytes: u64,
    cache: SpinLock<BlockArcCache>,
}

impl ElysiaZfsBlockAdapter {
    fn new(dev: Box<dyn VfsBlockDevice>) -> Result<Self> {
        let size_bytes = dev.size_bytes().ok_or(KernelError::NotSupported)?;
        Ok(Self {
            buf: BlockBuffer::new(dev),
            size_bytes,
            cache: SpinLock::new(BlockArcCache::new(BLOCK_ARC_DEFAULT_CAPACITY)),
        })
    }

    fn read_at_inner(&self, offset: u64, out: &mut [u8]) -> core::result::Result<(), ZfsError> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or(ZfsError::OutOfBounds {
                offset,
                len: out.len(),
                device_size: self.size_bytes,
            })?;
        if end > self.size_bytes {
            return Err(ZfsError::OutOfBounds {
                offset,
                len: out.len(),
                device_size: self.size_bytes,
            });
        }
        if out.is_empty() {
            return Ok(());
        }

        // Serve reads up to 128 KiB through the 4 MiB adaptive replacement
        // cache (`BlockArcCache`) covering ZFS labels, uberblocks, MOS/dnode/ZAP
        // metadata, indirect blocks, and normal data blocks. Reads <= 32 KiB
        // carry the metadata-priority hint so sequential scans cannot evict
        // hot root-boot metadata.
        if out.len() <= BLOCK_ARC_MAX_CACHED_READ {
            let promote_hint = out.len() <= BLOCK_ARC_METADATA_THRESHOLD;
            let mut pos = 0usize;
            let mut cur = offset;
            while pos < out.len() {
                let blk_idx = cur / CACHE_BLOCK_SIZE as u64;
                let in_blk = (cur % CACHE_BLOCK_SIZE as u64) as usize;
                let take = (out.len() - pos).min(CACHE_BLOCK_SIZE - in_blk);
                let blk_off = blk_idx * CACHE_BLOCK_SIZE as u64;
                let blk_avail = (self.size_bytes - blk_off).min(CACHE_BLOCK_SIZE as u64) as usize;

                if let Some(cached) = self.cache.lock_save_irq().get(blk_idx) {
                    out[pos..pos + take].copy_from_slice(&cached[in_blk..in_blk + take]);
                } else {
                    let mut page = [0u8; CACHE_BLOCK_SIZE];
                    poll_sync_block(self.buf.read_at(blk_off, &mut page[..blk_avail]))
                        .map_err(|_| ZfsError::IoError(-5))?;
                    out[pos..pos + take].copy_from_slice(&page[in_blk..in_blk + take]);
                    if blk_avail == CACHE_BLOCK_SIZE {
                        self.cache
                            .lock_save_irq()
                            .insert(blk_idx, page, promote_hint);
                    }
                }
                pos += take;
                cur += take as u64;
            }
            return Ok(());
        }

        poll_sync_block(self.buf.read_at(offset, out)).map_err(|_| ZfsError::IoError(-5))
    }
}

type SharedZfsDev = vdev::SharedDev<ElysiaZfsBlockAdapter>;

impl ZfsBlockDevice for ElysiaZfsBlockAdapter {
    fn size(&self) -> u64 {
        self.size_bytes
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> core::result::Result<(), ZfsError> {
        self.read_at_inner(offset, out)
    }
}

impl ZfsBlockDeviceMut for ElysiaZfsBlockAdapter {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> core::result::Result<(), ZfsError> {
        vdev::ZfsBlockDeviceMut::write_at_inner(self, offset, data)
    }

    fn flush(&mut self) -> core::result::Result<(), ZfsError> {
        vdev::ZfsBlockDeviceMut::flush_inner(self)
    }
}

impl vdev::ZfsBlockDeviceMut for ElysiaZfsBlockAdapter {
    fn write_at_inner(&self, offset: u64, data: &[u8]) -> core::result::Result<(), ZfsError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(ZfsError::OutOfBounds {
                offset,
                len: data.len(),
                device_size: self.size_bytes,
            })?;
        if end > self.size_bytes {
            return Err(ZfsError::OutOfBounds {
                offset,
                len: data.len(),
                device_size: self.size_bytes,
            });
        }
        if data.is_empty() {
            return Ok(());
        }

        self.cache
            .lock_save_irq()
            .invalidate_range(offset, data.len());
        poll_sync_block(self.buf.write_at(offset, data)).map_err(|_| ZfsError::IoError(-5))
    }

    fn flush_inner(&self) -> core::result::Result<(), ZfsError> {
        poll_sync_block(self.buf.sync()).map_err(|_| ZfsError::IoError(-5))
    }
}

struct ZfsRwState {
    dataset: OpenedDataset,
    writer: Option<ZfsDatasetWriter<SharedZfsDev, ScalarAccel>>,
    dirty: bool,
}

struct ZfsMountState {
    fs_id: u64,
    pool_name: String,
    dev: SharedZfsDev,
    rw: SpinLock<ZfsRwState>,
}

impl ZfsMountState {
    /// Commits any pending TXG mutations and refreshes the committed `OpenedDataset`
    /// snapshot so subsequent ZPL reads see the newly committed uberblock and blocks.
    fn flush_locked(&self, rw: &mut ZfsRwState) -> Result<()> {
        if !rw.dirty {
            return Ok(());
        }
        // Dirty without a writer means publication failed. Keep sync/read errors
        // sticky until remount: the last barrier may have failed after label I/O.
        let writer = rw.writer.as_mut().ok_or(FsError::InvalidInput)?;
        match writer.commit_and_reopen() {
            Ok(dataset) => rw.dataset = dataset,
            Err(err) => {
                rw.writer = None;
                return Err(zfs_err_to_kernel(err));
            }
        }
        rw.dirty = false;
        Ok(())
    }

    fn flush_if_dirty(&self) -> Result<()> {
        let mut rw = self.rw.lock_save_irq();
        self.flush_locked(&mut rw)
    }

    fn with_zpl<R>(
        &self,
        f: impl FnOnce(&ZplFilesystem<'_, SharedZfsDev>) -> Result<R>,
    ) -> Result<R> {
        let mut rw = self.rw.lock_save_irq();
        self.flush_locked(&mut rw)?;
        let zpl = ZplFilesystem::open(&self.dev, &rw.dataset).map_err(zfs_err_to_kernel)?;
        f(&zpl)
    }

    fn with_writer<R>(
        &self,
        f: impl FnOnce(&mut ZfsDatasetWriter<SharedZfsDev, ScalarAccel>) -> Result<R>,
    ) -> Result<R> {
        let mut rw = self.rw.lock_save_irq();
        let writer = rw
            .writer
            .as_mut()
            .ok_or(KernelError::Fs(FsError::ReadOnlyFilesystem))?;
        let out = f(writer)?;
        rw.dirty = true;
        Ok(out)
    }
}

/// Live mounted OpenZFS filesystem (`ZFS-M3b` / `ZFS-M3c`).
pub struct ElysiaZfsFilesystem {
    state: Arc<ZfsMountState>,
    root_ino: u64,
}

impl ElysiaZfsFilesystem {
    /// Mount an explicitly selected encrypted root dataset read-write using a
    /// TPM2-unsealed [`elysia_zfs::SealedRootKey`].
    ///
    /// Fails closed if the dataset is unencrypted, absent, fails key/HMAC
    /// verification, or cannot be opened read-write.
    #[cfg(target_arch = "x86_64")]
    pub fn mount_encrypted_root(
        dev: Box<dyn VfsBlockDevice>,
        fs_id: u64,
        sealed_key: &elysia_zfs::SealedRootKey,
    ) -> Result<Arc<Self>> {
        let adapter = SharedZfsDev::Leaf(Arc::new(ElysiaZfsBlockAdapter::new(dev)?));
        Self::mount_encrypted_root_vdev(adapter, fs_id, sealed_key)
    }

    /// Discover and mount an encrypted root dataset from attached NVMe GPT
    /// partitions (then whole namespaces). Mirror members sharing a `pool_guid`
    /// are grouped into a single [`elysia_zfs::MirrorVdev`] (supporting both full
    /// multi-disk mirrors and degraded single-disk survival) and never fall back
    /// to an unmirrored single-leaf mount.
    #[cfg(target_arch = "x86_64")]
    pub fn mount_encrypted_root_from_nvme(
        fs_id: u64,
        sealed_key: &elysia_zfs::SealedRootKey,
    ) -> Result<(Arc<Self>, Vec<String>)> {
        let dataset_name = sealed_key.dataset();
        let mut mirror_groups: BTreeMap<u64, Vec<(String, ElysiaZfsBlockAdapter)>> =
            BTreeMap::new();
        let mut single_candidates: Vec<(String, ElysiaZfsBlockAdapter)> = Vec::new();

        for nvme_name in crate::drivers::nvme::nvme_partition_names()
            .into_iter()
            .chain(crate::drivers::nvme::nvme_device_names())
        {
            let Some(blk_dev) = crate::drivers::nvme::nvme_block_device_by_name(&nvme_name) else {
                continue;
            };
            let Ok(adapter) = ElysiaZfsBlockAdapter::new(blk_dev) else {
                continue;
            };
            let Ok(probe) = elysia_zfs::probe_vdev(&adapter) else {
                continue;
            };
            let cfg = &probe.best_label().config;
            if !elysia_zfs_ioctl::dispatch::is_filesystem_in_pool(dataset_name, &cfg.name) {
                continue;
            }
            if elysia_zfs::is_mirror_label(cfg) {
                mirror_groups
                    .entry(cfg.pool_guid)
                    .or_default()
                    .push((nvme_name, adapter));
            } else {
                single_candidates.push((nvme_name, adapter));
            }
        }

        let mut last_err = None;
        for (pool_guid, members) in mirror_groups {
            let mut names = Vec::with_capacity(members.len());
            let mut devs = Vec::with_capacity(members.len());
            for (name, dev) in members {
                names.push(name);
                devs.push(dev);
            }
            let joined = names.join(",");
            info!("zfs: discovered mirror pool_guid={pool_guid:#018x} members=[{joined}]");
            match SharedZfsDev::open_mirror_discovered(devs)
                .map_err(zfs_err_to_kernel)
                .and_then(|adapter| Self::mount_encrypted_root_vdev(adapter, fs_id, sealed_key))
            {
                Ok(fs) => return Ok((fs, names)),
                Err(e) => last_err = Some(e),
            }
        }

        for (name, dev) in single_candidates {
            let adapter = SharedZfsDev::Leaf(Arc::new(dev));
            match Self::mount_encrypted_root_vdev(adapter, fs_id, sealed_key) {
                Ok(fs) => return Ok((fs, alloc::vec![name])),
                Err(e) => last_err = Some(e),
            }
        }

        Err(last_err.unwrap_or_else(|| FsError::NotFound.into()))
    }

    #[cfg(target_arch = "x86_64")]
    fn mount_encrypted_root_vdev(
        adapter: SharedZfsDev,
        fs_id: u64,
        sealed_key: &elysia_zfs::SealedRootKey,
    ) -> Result<Arc<Self>> {
        let dataset_name = sealed_key.dataset();
        let pool = adapter.open_pool().map_err(zfs_err_to_kernel)?;
        let pool_name = String::from(pool.name());
        let txg = pool.txg();
        if !elysia_zfs_ioctl::dispatch::is_filesystem_in_pool(dataset_name, &pool_name) {
            return Err(FsError::NotFound.into());
        }
        let wrapping_key = elysia_zfs::verify_encrypted_root_key(&pool, dataset_name, sealed_key)
            .map_err(zfs_err_to_kernel)?;
        let key = DatasetKey::Wrapping(&wrapping_key);
        let dataset = pool
            .open_encrypted_head(dataset_name, key)
            .map_err(zfs_err_to_kernel)?;
        let root_ino = {
            let zpl = ZplFilesystem::open(&adapter, &dataset).map_err(zfs_err_to_kernel)?;
            zpl.root_ino()
        };
        let writer = ZfsDatasetWriter::open_with_key(adapter.clone(), dataset_name, key)
            .map_err(zfs_err_to_kernel)?;
        drop(wrapping_key);

        let mut keys = LOADED_KEYS.lock_save_irq();
        if keys.contains_key(dataset_name) {
            return Err(FsError::AlreadyExists.into());
        }
        keys.insert(
            String::from(dataset_name),
            LoadedKey {
                format: elysia_zfs_ioctl::KeyFormat::Raw32,
                bytes: sealed_key.raw_bytes().to_vec(),
                authenticated: true,
            },
        );
        drop(keys);

        if let SharedZfsDev::Mirror(v) = &adapter {
            let v = v.lock_save_irq();
            info!(
                "zfs: mirror children={} healthy={} degraded_mask={:#x}",
                v.child_count(),
                v.healthy_count(),
                v.degraded_mask()
            );
        }
        info!(
            "zfs: mounted encrypted root dataset \"{dataset_name}\" (txg={txg}, root_ino={root_ino}, mode=rw, encryption=aes-gcm)"
        );
        let state = Arc::new(ZfsMountState {
            fs_id,
            pool_name,
            dev: adapter,
            rw: SpinLock::new(ZfsRwState {
                dataset,
                writer: Some(writer),
                dirty: false,
            }),
        });
        MOUNTED_ZFS.lock_save_irq().push(Arc::downgrade(&state));
        Ok(Arc::new(Self { state, root_ino }))
    }

    /// Mount the pool root, or the filesystem `dataset` within the pool.
    ///
    /// An encrypted dataset needs a key loaded with `ZFS_IOC_LOAD_KEY` for it or
    /// its encryption root, and mounts read-write when the pool is writable.
    pub fn mount(
        dev: Box<dyn VfsBlockDevice>,
        fs_id: u64,
        dataset: Option<&str>,
    ) -> Result<Arc<Self>> {
        let adapter = SharedZfsDev::Leaf(Arc::new(ElysiaZfsBlockAdapter::new(dev)?));
        Self::mount_vdev(adapter, fs_id, dataset, false)
    }

    /// With `read_only`, no writer is opened, so nothing writes to the pool.
    fn mount_vdev(
        adapter: SharedZfsDev,
        fs_id: u64,
        dataset: Option<&str>,
        read_only: bool,
    ) -> Result<Arc<Self>> {
        let pool = adapter.open_pool().map_err(zfs_err_to_kernel)?;
        let pool_name = String::from(pool.name());
        let txg = pool.txg();
        let dataset_name = String::from(dataset.unwrap_or(&pool_name));
        if !elysia_zfs_ioctl::dispatch::is_filesystem_in_pool(&dataset_name, &pool_name) {
            return Err(FsError::NotFound.into());
        }
        let loaded_key = loaded_key_for(&dataset_name);
        // Derive the wrapping key once (PBKDF2 for passphrases) and reuse it for
        // both the read-side open and the writer.
        let wrapping_key = match &loaded_key {
            Some((root, k)) => match pool.wrapping_key_for(&dataset_name, k.dataset_key()) {
                Ok(wkey) => {
                    // Only an unwrap of the key root's own DSL crypto key authenticates
                    // it; a descendant may be a separate encryption root.
                    if wkey.is_some() && !k.authenticated && *root == dataset_name {
                        mark_key_authenticated(root, k);
                    }
                    wkey
                }
                Err(err) => {
                    // A key that fails to unwrap the DSL crypto key of the dataset it was
                    // loaded for is wrong for this pool: drop it, as `zfs load-key` would
                    // have refused it. A key loaded for an ancestor may belong to a
                    // different encryption root, so it is kept. Other errors, such as
                    // `InvalidKeyLength` from on-disk crypto metadata (the ioctl already
                    // rejects raw keys that are not 32 bytes), and object-set MAC failures
                    // below point at the data and keep the key too.
                    if matches!(err, ZfsError::MacVerificationFailed)
                        && *root == dataset_name
                        && !k.authenticated
                    {
                        evict_unauthenticated_key(root, k);
                    }
                    return Err(zfs_err_to_kernel(err));
                }
            },
            None => None,
        };
        let key = wrapping_key
            .as_ref()
            .map_or(DatasetKey::None, DatasetKey::Wrapping);
        let dataset = pool
            .open_dataset(&dataset_name, key)
            .map_err(zfs_err_to_kernel)?;
        let root_ino = {
            let zpl = ZplFilesystem::open(&adapter, &dataset).map_err(zfs_err_to_kernel)?;
            zpl.root_ino()
        };
        if let SharedZfsDev::Raidz(v) = &adapter {
            let v = v.lock_save_irq();
            info!(
                "zfs: {:?} width={} degraded_mask={:#x}",
                v.parity(),
                v.dcols(),
                v.degraded_mask()
            );
        }
        if let SharedZfsDev::Mirror(v) = &adapter {
            let v = v.lock_save_irq();
            info!(
                "zfs: mirror children={} healthy={} degraded_mask={:#x}",
                v.child_count(),
                v.healthy_count(),
                v.degraded_mask()
            );
        }
        let simd_caps = probe_zfs_accel_caps();
        with_zfs_accel(None, |accel| {
            info!(
                "zfs: simd_caps avx2={} avx512={} sha_ni={} vaes={} (unguarded_scalar={})",
                simd_caps.avx2,
                simd_caps.avx512_full,
                simd_caps.sha_ni,
                simd_caps.vaes_avx512,
                !accel.is_simd_enabled()
            );
        });
        // Leaf and RAIDZ share the writer. A failed open stays read-only; a
        // later failed publication retires the writer until remount.
        let writer = if read_only {
            None
        } else {
            match ZfsDatasetWriter::open_with_key(adapter.clone(), &dataset_name, key) {
                Ok(w) => Some(w),
                Err(err) => {
                    info!("zfs: dataset \"{dataset_name}\" mounted read-only ({err})");
                    None
                }
            }
        };
        drop(wrapping_key);
        drop(loaded_key);
        let rw_mode = if writer.is_some() { "rw" } else { "ro" };
        let crypt = if dataset.crypt_key.is_some() {
            "aes-gcm"
        } else {
            "off"
        };
        info!(
            "zfs: mounted dataset \"{dataset_name}\" (txg={txg}, root_ino={root_ino}, mode={rw_mode}, encryption={crypt})"
        );

        let state = Arc::new(ZfsMountState {
            fs_id,
            pool_name,
            dev: adapter,
            rw: SpinLock::new(ZfsRwState {
                dataset,
                writer,
                dirty: false,
            }),
        });
        MOUNTED_ZFS.lock_save_irq().push(Arc::downgrade(&state));

        Ok(Arc::new(Self { state, root_ino }))
    }
}

impl Drop for ElysiaZfsFilesystem {
    fn drop(&mut self) {
        if let Err(err) = self.state.flush_if_dirty() {
            warn!("zfs: failed to flush dirty TXG on drop: {err}");
        }
    }
}

#[async_trait]
impl Filesystem for ElysiaZfsFilesystem {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(Arc::new(ElysiaZfsInode::new(
            Arc::clone(&self.state),
            self.root_ino,
            None,
        )))
    }

    fn id(&self) -> u64 {
        self.state.fs_id
    }

    fn magic(&self) -> u64 {
        ZFS_SUPER_MAGIC
    }

    async fn statfs(&self) -> Result<FilesystemStats> {
        let total_blocks = self.state.dev.size() / CACHE_BLOCK_SIZE as u64;
        let free_blocks = self
            .state
            .rw
            .lock_save_irq()
            .writer
            .as_ref()
            .map(|w| w.allocator().total_free_bytes() / CACHE_BLOCK_SIZE as u64);
        let read_only = free_blocks.is_none();
        let free_blocks = free_blocks.unwrap_or(0);
        Ok(FilesystemStats {
            magic: ZFS_SUPER_MAGIC,
            id: self.state.fs_id,
            block_size: CACHE_BLOCK_SIZE as u64,
            blocks: total_blocks,
            blocks_free: free_blocks,
            blocks_available: free_blocks,
            files: 0,
            files_free: 0,
            name_length: 255,
            fragment_size: CACHE_BLOCK_SIZE as u64,
            flags: u64::from(read_only), // ST_RDONLY
        })
    }

    async fn sync(&self) -> Result<()> {
        self.state.flush_if_dirty()
    }
}

fn zpl_type_to_vfs(st: &ZplStat) -> FileType {
    match st.node_type {
        ZplNodeType::Directory => FileType::Directory,
        ZplNodeType::Symlink => FileType::Symlink,
        ZplNodeType::Fifo => FileType::Fifo,
        ZplNodeType::Socket => FileType::Socket,
        ZplNodeType::CharDevice => FileType::CharDevice(CharDevDescriptor {
            major: (st.rdev >> 8) & 0xfff,
            minor: st.rdev & 0xff,
        }),
        ZplNodeType::BlockDevice => FileType::BlockDevice(CharDevDescriptor {
            major: (st.rdev >> 8) & 0xfff,
            minor: st.rdev & 0xff,
        }),
        _ => FileType::File,
    }
}

fn zpl_dtype_to_vfs(d_type: u8) -> FileType {
    match d_type {
        elysia_zfs::DT_DIR => FileType::Directory,
        elysia_zfs::DT_LNK => FileType::Symlink,
        elysia_zfs::DT_FIFO => FileType::Fifo,
        elysia_zfs::DT_SOCK => FileType::Socket,
        elysia_zfs::DT_CHR => FileType::CharDevice(CharDevDescriptor { major: 0, minor: 0 }),
        elysia_zfs::DT_BLK => FileType::BlockDevice(CharDevDescriptor { major: 0, minor: 0 }),
        _ => FileType::File,
    }
}

fn zfs_time(ts: [u64; 2]) -> Duration {
    Duration::new(ts[0], ts[1].min(999_999_999) as u32)
}

/// VFS `Inode` adapter backed by an OpenZFS ZPL object ID.
pub struct ElysiaZfsInode {
    state: Arc<ZfsMountState>,
    ino: AtomicU64,
    parent_and_name: SpinLock<Option<(u64, String)>>,
}

impl ElysiaZfsInode {
    fn new(state: Arc<ZfsMountState>, ino: u64, parent_and_name: Option<(u64, String)>) -> Self {
        Self {
            state,
            ino: AtomicU64::new(ino),
            parent_and_name: SpinLock::new(parent_and_name),
        }
    }

    fn ino(&self) -> u64 {
        self.ino.load(Ordering::Acquire)
    }
}

#[async_trait]
impl Inode for ElysiaZfsInode {
    fn id(&self) -> InodeId {
        InodeId::from_fsid_and_inodeid(self.state.fs_id, self.ino())
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let ino = self.ino();
        self.state
            .with_zpl(|zpl| zpl.read_file(ino, offset, buf).map_err(zfs_err_to_kernel))
    }

    async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        let ino = self.ino();
        self.state.with_writer(|writer| {
            writer
                .write_file(ino, offset, buf)
                .map_err(zfs_err_to_kernel)?;
            Ok(buf.len())
        })
    }

    async fn truncate(&self, size: u64) -> Result<()> {
        let ino = self.ino();
        let mut rw = self.state.rw.lock_save_irq();
        // Flush any staged TXGs before inspecting committed size or performing a
        // destructive unlink+recreate shrink so rollback has a clean on-disk anchor.
        self.state.flush_locked(&mut rw)?;

        let st = {
            let zpl =
                ZplFilesystem::open(&self.state.dev, &rw.dataset).map_err(zfs_err_to_kernel)?;
            zpl.stat(ino).map_err(zfs_err_to_kernel)?
        };
        if st.node_type != ZplNodeType::RegularFile {
            return Err(FsError::IsADirectory.into());
        }
        if size == st.size {
            return Ok(());
        }
        if size > st.size {
            let add_bytes = size - st.size;
            let writer = rw
                .writer
                .as_mut()
                .ok_or(KernelError::Fs(FsError::ReadOnlyFilesystem))?;
            if add_bytes > writer.allocator().total_free_bytes() {
                return Err(KernelError::NoMemory);
            }
            let mut pos = st.size;
            let zeros = vec![0u8; TRUNCATE_ZERO_CHUNK];
            while pos < size {
                let take = ((size - pos) as usize).min(TRUNCATE_ZERO_CHUNK);
                writer
                    .write_file(ino, pos, &zeros[..take])
                    .map_err(zfs_err_to_kernel)?;
                pos += take as u64;
            }
            rw.dirty = true;
            return Ok(());
        }

        // `ZfsDatasetWriter` does not shrink dnode size in place; replace the
        // regular file in its parent directory and preserve its leading bytes.
        let parent_name = self.parent_and_name.lock_save_irq().clone();
        let Some((parent_ino, name)) = parent_name else {
            return Err(KernelError::NotSupported);
        };
        let keep_len = usize::try_from(size).map_err(|_| KernelError::InvalidValue)?;
        if keep_len > MAX_ZFS_TRUNCATE_KEEP_BYTES {
            return Err(KernelError::NoMemory);
        }

        let mut kept = vec![0u8; keep_len];
        {
            let zpl =
                ZplFilesystem::open(&self.state.dev, &rw.dataset).map_err(zfs_err_to_kernel)?;
            // Guard against cached `(parent_ino, name)` becoming stale after a
            // rename so `truncate` never unlinks an unrelated replacement entry.
            let current = zpl.lookup(parent_ino, &name).map_err(zfs_err_to_kernel)?;
            if current.ino != ino {
                return Err(FsError::NotFound.into());
            }
            let mut read_off = 0usize;
            while read_off < keep_len {
                let n = zpl
                    .read_file(ino, read_off as u64, &mut kept[read_off..])
                    .map_err(zfs_err_to_kernel)?;
                if n == 0 {
                    break;
                }
                read_off += n;
            }
        }

        let writer = rw
            .writer
            .as_mut()
            .ok_or(KernelError::Fs(FsError::ReadOnlyFilesystem))?;
        writer
            .unlink(parent_ino, &name)
            .map_err(zfs_err_to_kernel)?;
        match writer.create_file(
            parent_ino,
            &name,
            st.mode & 0o7777,
            u64::from(st.uid),
            u64::from(st.gid),
            &kept,
        ) {
            Ok(new_ino) => {
                rw.dirty = true;
                self.ino.store(new_ino, Ordering::Release);
                Ok(())
            }
            Err(err) => {
                // Roll back the staged `unlink` by reloading the writer from the
                // last committed uberblock (`flush_locked` succeeded above).
                rw.writer =
                    ZfsDatasetWriter::open(self.state.dev.clone(), &self.state.pool_name).ok();
                rw.dirty = false;
                Err(zfs_err_to_kernel(err))
            }
        }
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let ino = self.ino();
        let st = self
            .state
            .with_zpl(|zpl| zpl.stat(ino).map_err(zfs_err_to_kernel))?;
        Ok(FileAttr {
            id: self.id(),
            size: st.size,
            block_size: st.block_size.max(512),
            blocks: st.size.div_ceil(512),
            atime: zfs_time(st.atime),
            btime: zfs_time(st.crtime),
            mtime: zfs_time(st.mtime),
            ctime: zfs_time(st.ctime),
            file_type: zpl_type_to_vfs(&st),
            permissions: FilePermissions::from_bits_truncate(st.mode as u16),
            nlinks: st.nlink as u32,
            uid: Uid::new(st.uid),
            gid: Gid::new(st.gid),
        })
    }

    async fn getxattr(&self, name: &str) -> Result<Vec<u8>> {
        let ino = self.ino();
        self.state.with_zpl(
            |zpl| match zpl.get_xattr(ino, name).map_err(zfs_err_to_kernel)? {
                Some(val) => Ok(val),
                None => Err(FsError::NotFound.into()),
            },
        )
    }

    async fn listxattr(&self) -> Result<Vec<String>> {
        let ino = self.ino();
        self.state
            .with_zpl(|zpl| zpl.list_xattrs(ino).map_err(zfs_err_to_kernel))
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let parent_ino = self.ino();
        let child_ino = self.state.with_zpl(|zpl| {
            let entry = zpl.lookup(parent_ino, name).map_err(zfs_err_to_kernel)?;
            Ok(entry.ino)
        })?;
        Ok(Arc::new(ElysiaZfsInode::new(
            Arc::clone(&self.state),
            child_ino,
            Some((parent_ino, String::from(name))),
        )))
    }

    async fn create(
        &self,
        name: &str,
        file_type: FileType,
        permissions: FilePermissions,
        _time: Option<Duration>,
    ) -> Result<Arc<dyn Inode>> {
        let parent_ino = self.ino();
        let mode_perms = u32::from(permissions.bits() & 0o7777);
        let child_ino = self.state.with_writer(|writer| match file_type {
            FileType::File => writer
                .create_file(parent_ino, name, mode_perms, 0, 0, &[])
                .map_err(zfs_err_to_kernel),
            FileType::Directory => writer
                .create_dir(parent_ino, name, mode_perms, 0, 0)
                .map_err(zfs_err_to_kernel),
            _ => Err(KernelError::NotSupported),
        })?;
        Ok(Arc::new(ElysiaZfsInode::new(
            Arc::clone(&self.state),
            child_ino,
            Some((parent_ino, String::from(name))),
        )))
    }

    async fn unlink(&self, name: &str) -> Result<()> {
        let parent_ino = self.ino();
        self.state.with_writer(|writer| {
            writer.unlink(parent_ino, name).map_err(zfs_err_to_kernel)?;
            Ok(())
        })
    }

    async fn rename_from(
        &self,
        old_parent: Arc<dyn Inode>,
        old_name: &str,
        new_name: &str,
        no_replace: bool,
    ) -> Result<()> {
        let old_zfs = old_parent
            .as_any()
            .downcast_ref::<ElysiaZfsInode>()
            .ok_or(KernelError::Fs(FsError::InvalidInput))?;
        if self.state.fs_id != old_zfs.state.fs_id {
            return Err(FsError::InvalidInput.into());
        }
        let old_parent_ino = old_zfs.ino();
        let new_parent_ino = self.ino();
        let mut rw = self.state.rw.lock_save_irq();
        self.state.flush_locked(&mut rw)?;
        if no_replace {
            let zpl =
                ZplFilesystem::open(&self.state.dev, &rw.dataset).map_err(zfs_err_to_kernel)?;
            if zpl.lookup(new_parent_ino, new_name).is_ok() {
                return Err(FsError::AlreadyExists.into());
            }
        }
        let writer = rw
            .writer
            .as_mut()
            .ok_or(KernelError::Fs(FsError::ReadOnlyFilesystem))?;
        writer
            .rename(old_parent_ino, old_name, new_parent_ino, new_name)
            .map_err(zfs_err_to_kernel)?;
        rw.dirty = true;
        Ok(())
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let ino = self.ino();
        let all = self.state.with_zpl(|zpl| {
            let st = zpl.stat(ino).map_err(zfs_err_to_kernel)?;
            if st.node_type != ZplNodeType::Directory {
                return Err(FsError::NotADirectory.into());
            }
            let parent_ino = if st.parent == 0 {
                zpl.root_ino()
            } else {
                st.parent
            };

            let entries_raw = zpl.readdir(ino).map_err(zfs_err_to_kernel)?;
            let mut all = Vec::with_capacity(entries_raw.len() + 2);
            all.push(Dirent::new(
                String::from("."),
                InodeId::from_fsid_and_inodeid(self.state.fs_id, ino),
                FileType::Directory,
                1,
            ));
            all.push(Dirent::new(
                String::from(".."),
                InodeId::from_fsid_and_inodeid(self.state.fs_id, parent_ino),
                FileType::Directory,
                2,
            ));
            for (idx, entry) in entries_raw.into_iter().enumerate() {
                all.push(Dirent::new(
                    entry.name,
                    InodeId::from_fsid_and_inodeid(self.state.fs_id, entry.ino),
                    zpl_dtype_to_vfs(entry.d_type),
                    (idx + 3) as u64,
                ));
            }
            Ok(all)
        })?;
        Ok(Box::new(SimpleDirStream::new(all, start_offset)))
    }

    async fn readlink(&self) -> Result<PathBuf> {
        let ino = self.ino();
        let target = self
            .state
            .with_zpl(|zpl| zpl.readlink(ino).map_err(zfs_err_to_kernel))?;
        Ok(PathBuf::from(target))
    }

    async fn datasync(&self) -> Result<()> {
        self.state.flush_if_dirty()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Filesystem driver registration for `"zfs"`.
pub struct ZfsDriver;

impl ZfsDriver {
    pub fn new() -> Self {
        Self
    }
}

impl Driver for ZfsDriver {
    fn name(&self) -> &'static str {
        "zfs"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for ZfsDriver {
    /// `options` is a comma-separated list accepting an optional `raidz:` source,
    /// an optional `ro` flag (in either order with `raidz:`), and an optional
    /// `dataset=<pool/fs>`. Duplicate, empty, and unknown options are rejected
    /// rather than ignored.
    async fn construct_with_options(
        &self,
        fs_id: u64,
        device: Option<Box<dyn VfsBlockDevice>>,
        options: Option<&str>,
    ) -> Result<Arc<dyn Filesystem>> {
        let opts = elysia_zfs_ioctl::dispatch::parse_zfs_mount_options(options.unwrap_or(""))
            .map_err(|_| KernelError::OpNotSupported)?;
        let Some(source) = opts.source else {
            let dev = device.ok_or(KernelError::InvalidValue)?;
            let adapter = SharedZfsDev::Leaf(Arc::new(ElysiaZfsBlockAdapter::new(dev)?));
            return Ok(ElysiaZfsFilesystem::mount_vdev(
                adapter,
                fs_id,
                opts.dataset,
                opts.read_only,
            )?);
        };
        Self::construct_raidz(fs_id, source, opts.dataset, opts.read_only)
    }

    async fn construct(
        &self,
        fs_id: u64,
        device: Option<Box<dyn VfsBlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        match device {
            Some(dev) => Ok(ElysiaZfsFilesystem::mount(dev, fs_id, None)?),
            None => {
                warn!("Could not mount zfs with no block device");
                Err(KernelError::InvalidValue)
            }
        }
    }
}

impl ZfsDriver {
    #[cfg(target_arch = "x86_64")]
    fn construct_raidz(
        fs_id: u64,
        source: &str,
        dataset: Option<&str>,
        read_only: bool,
    ) -> Result<Arc<dyn Filesystem>> {
        let adapter = SharedZfsDev::open_raidz(source, |name| {
            let dev = match name.strip_prefix("/dev/").unwrap_or(name) {
                "nvme0n1" => crate::drivers::nvme::primary_nvme_block_device(),
                _ => crate::drivers::virtio::block_device_by_name(name),
            }?;
            ElysiaZfsBlockAdapter::new(dev).ok()
        })
        .map_err(zfs_err_to_kernel)?;
        Ok(ElysiaZfsFilesystem::mount_vdev(
            adapter, fs_id, dataset, read_only,
        )?)
    }

    /// RAIDZ sources name block devices that only the x86_64 build can look up,
    /// so on other architectures the source never resolves to a device.
    #[cfg(not(target_arch = "x86_64"))]
    fn construct_raidz(
        _fs_id: u64,
        _source: &str,
        _dataset: Option<&str>,
        _read_only: bool,
    ) -> Result<Arc<dyn Filesystem>> {
        Err(KernelError::InvalidValue)
    }
}

#[cfg(test)]
mod tests {
    use super::zfs_err_to_kernel;
    use elysia_lib::error::{
        FsError, KernelError,
        syscall_error::{
            EACCES, EEXIST, EINVAL, EIO, EISDIR, ELOOP, ENOENT, ENOMEM, ENOTDIR, ENOTEMPTY, EROFS,
            kern_err_to_syscall,
        },
    };
    use elysia_macros::ktest;
    use elysia_zfs::ZfsError;

    #[ktest]
    fn zfs_err_to_kernel_maps_io_and_checksum_errors_to_eio() {
        let io_cases = [
            ZfsError::IoError(-5),
            ZfsError::ChecksumMismatch {
                expected: [1, 2, 3, 4],
                actual: [5, 6, 7, 8],
            },
            ZfsError::BadEckMagic(0),
            ZfsError::AllDvasFailed,
            ZfsError::NoValidLabel,
            ZfsError::NoValidUberblock,
            ZfsError::RaidzReconstructionFailed,
        ];
        for err in io_cases {
            let mapped = zfs_err_to_kernel(err);
            assert_eq!(mapped, KernelError::Fs(FsError::Io));
            assert_eq!(kern_err_to_syscall(mapped), EIO);
        }

        let unchanged_cases = [
            (ZfsError::PathNotFound, ENOENT),
            (ZfsError::DatasetNotFound, ENOENT),
            (ZfsError::SnapshotNotFound, ENOENT),
            (ZfsError::NotADirectory, ENOTDIR),
            (ZfsError::NotARegularFile, EISDIR),
            (ZfsError::NotASymlink, EINVAL),
            (ZfsError::SymlinkLoop, ELOOP),
            (ZfsError::AlreadyExists, EEXIST),
            (ZfsError::DirectoryNotEmpty, ENOTEMPTY),
            (
                ZfsError::OutOfBounds {
                    offset: 0,
                    len: 1,
                    device_size: 0,
                },
                EINVAL,
            ),
            (ZfsError::NoSpace, ENOMEM),
            (ZfsError::ReadOnlyDataset, EROFS),
            (ZfsError::MissingEncryptionKey, EACCES),
            (ZfsError::MacVerificationFailed, EACCES),
            (ZfsError::InvalidAshift(3), EINVAL),
        ];
        for (err, expected_errno) in unchanged_cases {
            assert_eq!(kern_err_to_syscall(zfs_err_to_kernel(err)), expected_errno);
        }
    }

    #[ktest]
    fn zfs_simd_accel_fails_closed_without_fpu_guard() {
        let caps = super::probe_zfs_accel_caps();
        #[cfg(not(target_arch = "x86_64"))]
        assert_eq!(caps, elysia_zfs_simd::CpuSimdCaps::scalar());
        let _ = caps;
        super::with_zfs_accel(None, |accel| {
            assert!(!accel.is_simd_enabled());
            assert_eq!(accel.caps(), elysia_zfs_simd::CpuSimdCaps::scalar());
        });
    }
}
