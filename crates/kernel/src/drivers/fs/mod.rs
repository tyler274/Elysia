use alloc::boxed::Box;
use alloc::sync::Arc;
use bcachefs::BcachefsFsDriver;
use cgroup::CgroupFsDriver;
use dev::DevFsDriver;
use ext4::Ext4FsDriver;
use f2fs::F2fsFsDriver;
use fat32::Fat32FsDriver;
use overlay::OverlayFsDriver;
use proc::ProcFsDriver;
use squashfs::SquashFsDriver;
use sys::SysFsDriver;
use tmpfs::TmpFsDriver;
use wave38::{CephFsDriver, ExfatFsDriver, Nfs4FsDriver, Ntfs3FsDriver};
use xfs::XfsFsDriver;
use zfs::ZfsDriver;

use super::DM;

pub mod bcachefs;
pub mod cgroup;
pub mod dev;
pub mod ext4;
pub mod f2fs;
pub mod fat32;
pub mod overlay;
pub mod pidfs;
pub mod proc;
pub mod squashfs;
pub mod sys;
pub mod tmpfs;
pub mod wave38;
pub mod xfs;
pub mod zfs;

pub fn register_fs_drivers() {
    let mut dm = DM.lock_save_irq();

    dm.insert_driver(Arc::new(Ext4FsDriver::new()));
    dm.insert_driver(Arc::new(F2fsFsDriver::new()));
    dm.insert_driver(Arc::new(Fat32FsDriver::new()));
    dm.insert_driver(Arc::new(SquashFsDriver::new()));
    dm.insert_driver(Arc::new(DevFsDriver::new()));
    dm.insert_driver(Arc::new(DevFsDriver::devpts()));
    dm.insert_driver(Arc::new(ProcFsDriver::new()));
    dm.insert_driver(Arc::new(SysFsDriver::new()));
    dm.insert_driver(Arc::new(TmpFsDriver::new()));
    dm.insert_driver(Arc::new(TmpFsDriver::ramfs()));
    dm.insert_driver(Arc::new(CgroupFsDriver::new()));
    dm.insert_driver(Arc::new(ZfsDriver::new()));
    dm.insert_driver(Arc::new(BcachefsFsDriver::new()));
    dm.insert_driver(Arc::new(XfsFsDriver::new()));
    dm.insert_driver(Arc::new(OverlayFsDriver::new()));
    dm.insert_driver(Arc::new(Ntfs3FsDriver::new()));
    dm.insert_driver(Arc::new(ExfatFsDriver::new()));
    dm.insert_driver(Arc::new(CephFsDriver::new()));
    dm.insert_driver(Arc::new(Nfs4FsDriver::new()));
    dm.insert_driver(Arc::new(VirtioFsDriver));
}

struct VirtioFsDriver;
impl crate::drivers::Driver for VirtioFsDriver {
    fn name(&self) -> &'static str {
        "virtiofs"
    }
    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn crate::fs::FilesystemDriver>> {
        Some(self)
    }
}
#[async_trait::async_trait]
impl crate::fs::FilesystemDriver for VirtioFsDriver {
    async fn construct(
        &self,
        _id: u64,
        dev: Option<Box<dyn elysia_lib::fs::BlockDevice>>,
    ) -> elysia_lib::error::Result<Arc<dyn elysia_lib::fs::Filesystem>> {
        self.construct_with_options(_id, dev, None).await
    }
    async fn construct_with_options(
        &self,
        _id: u64,
        dev: Option<Box<dyn elysia_lib::fs::BlockDevice>>,
        options: Option<&str>,
    ) -> elysia_lib::error::Result<Arc<dyn elysia_lib::fs::Filesystem>> {
        if dev.is_some() {
            return Err(elysia_lib::error::KernelError::InvalidValue);
        }
        let raw = options.ok_or(elysia_lib::error::KernelError::InvalidValue)?;
        let opts = virtio_fs::parse_mount_options(raw)
            .map_err(|_| elysia_lib::error::KernelError::InvalidValue)?;
        let _ro = virtio_fs::VirtioFsRoMount::new_read_only(opts);
        Err(elysia_lib::error::KernelError::NotSupported)
    }
}

pub(crate) async fn load_staged_mirror(
    dev: &dyn elysia_lib::fs::BlockDevice,
    fs_blk_sz: usize,
    max_bytes: u64,
) -> elysia_lib::error::Result<alloc::vec::Vec<u8>> {
    use elysia_lib::error::KernelError;
    let dev_blk_sz = dev.block_size();
    if dev_blk_sz == 0 || dev_blk_sz > fs_blk_sz || !fs_blk_sz.is_multiple_of(dev_blk_sz) {
        return Err(KernelError::InvalidValue);
    }
    let total_bytes = dev.size_bytes().ok_or(KernelError::InvalidValue)?;
    if total_bytes > max_bytes {
        return Err(KernelError::NotSupported);
    }
    let blocks = total_bytes / (fs_blk_sz as u64);
    if blocks == 0 {
        return Err(KernelError::InvalidValue);
    }
    let byte_len = blocks
        .checked_mul(fs_blk_sz as u64)
        .ok_or(KernelError::InvalidValue)?;
    let mut raw =
        alloc::vec![0u8; usize::try_from(byte_len).map_err(|_| KernelError::InvalidValue)?];
    let mut off = 0usize;
    while off < raw.len() {
        let chunk = (raw.len() - off).min(fs_blk_sz);
        dev.read(
            (off as u64) / (dev_blk_sz as u64),
            &mut raw[off..off + chunk],
        )
        .await?;
        off += chunk;
    }
    Ok(raw)
}

pub(crate) async fn flush_staged_blocks<const B: usize>(
    dev: &dyn elysia_lib::fs::BlockDevice,
    take_dirty: impl FnOnce() -> elysia_lib::error::Result<alloc::vec::Vec<u64>>,
    read_blk: impl Fn(u64, &mut [u8; B]) -> elysia_lib::error::Result<()>,
    requeue: impl Fn(&[u64]),
) -> elysia_lib::error::Result<()> {
    use elysia_lib::error::KernelError;
    let dev_blk_sz = dev.block_size() as u64;
    if dev_blk_sz == 0 || dev_blk_sz > B as u64 || !(B as u64).is_multiple_of(dev_blk_sz) {
        return Err(KernelError::InvalidValue);
    }
    let dirty = take_dirty()?;
    let mut buf = [0u8; B];
    for (idx, &blk) in dirty.iter().enumerate() {
        let Some(byte_off) = blk.checked_mul(B as u64) else {
            requeue(&dirty[idx..]);
            return Err(KernelError::InvalidValue);
        };
        if let Err(err) = read_blk(blk, &mut buf) {
            requeue(&dirty[idx..]);
            return Err(err);
        }
        if let Err(err) = dev.write(byte_off / dev_blk_sz, &buf).await {
            requeue(&dirty[idx..]);
            return Err(err);
        }
    }
    if let Err(err) = dev.sync().await {
        requeue(&dirty);
        return Err(err);
    }
    Ok(())
}

macro_rules! blk_fs_driver {
    ($ty:ident, $name:literal, $ctor:expr) => {
        pub struct $ty;
        impl $ty {
            pub fn new() -> Self {
                Self
            }
        }
        impl crate::drivers::Driver for $ty {
            fn name(&self) -> &'static str {
                $name
            }
            fn as_filesystem_driver(
                self: alloc::sync::Arc<Self>,
            ) -> Option<alloc::sync::Arc<dyn crate::fs::FilesystemDriver>> {
                Some(self)
            }
        }
        #[async_trait::async_trait]
        impl crate::fs::FilesystemDriver for $ty {
            async fn construct(
                &self,
                fs_id: u64,
                device: Option<alloc::boxed::Box<dyn elysia_lib::fs::BlockDevice>>,
            ) -> elysia_lib::error::Result<alloc::sync::Arc<dyn elysia_lib::fs::Filesystem>> {
                let Some(dev) = device else {
                    log::warn!("Could not mount {} fs with no block device", $name);
                    return Err(elysia_lib::error::KernelError::InvalidValue);
                };
                let fs = ($ctor)(dev, fs_id).await;
                let fs: elysia_lib::error::Result<_> = fs;
                let fs: alloc::sync::Arc<dyn elysia_lib::fs::Filesystem> = fs?;
                Ok(fs)
            }
        }
    };
}
pub(crate) use blk_fs_driver;

pub(crate) struct VecDirStream {
    pub(crate) entries: alloc::vec::Vec<elysia_lib::fs::Dirent>,
    pub(crate) idx: usize,
}

#[async_trait::async_trait]
impl elysia_lib::fs::DirStream for VecDirStream {
    async fn next_entry(&mut self) -> elysia_lib::error::Result<Option<elysia_lib::fs::Dirent>> {
        let out = self.entries.get(self.idx).cloned();
        if out.is_some() {
            self.idx += 1;
        }
        Ok(out)
    }
}

macro_rules! staged_block_dev {
    ($blk:expr, $max:expr, $mem:ty, $trait:path, $res:path, $map:expr) => {
        struct StagedBlockDev {
            inner: $mem,
            dirty_blocks: alloc::collections::BTreeMap<u64, ()>,
        }
        impl StagedBlockDev {
            async fn load_from(
                dev: &dyn elysia_lib::fs::BlockDevice,
            ) -> elysia_lib::error::Result<Self> {
                let raw = super::load_staged_mirror(dev, $blk, $max).await?;
                Ok(Self {
                    inner: <$mem>::from_bytes(raw).map_err($map)?,
                    dirty_blocks: alloc::collections::BTreeMap::new(),
                })
            }
            fn take_dirty_blocks(&mut self) -> alloc::vec::Vec<u64> {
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
        impl $trait for StagedBlockDev {
            fn block_count(&self) -> u64 {
                self.inner.block_count()
            }
            fn read_block(&self, a: u64, out: &mut [u8; $blk]) -> $res {
                self.inner.read_block(a, out)
            }
            fn write_block(&mut self, a: u64, d: &[u8; $blk]) -> $res {
                self.inner.write_block(a, d)?;
                self.dirty_blocks.insert(a, ());
                Ok(())
            }
            fn flush(&mut self) -> $res {
                self.inner.flush()
            }
            fn discard(&mut self, s: u64, l: u64) -> $res {
                self.inner.discard(s, l)
            }
        }
    };
}
pub(crate) use staged_block_dev;

pub(crate) fn join_xattr_name(name_index: u8, name: &[u8]) -> Option<alloc::string::String> {
    let prefix = xattr::fs_xattr_prefix(name_index)?;
    Some(alloc::format!(
        "{prefix}{}",
        core::str::from_utf8(name).ok()?
    ))
}

pub(crate) fn split_xattr_name(name: &str) -> elysia_lib::error::Result<(u8, &[u8])> {
    use elysia_lib::error::KernelError;
    if let Some(pair) = xattr::split_fs_xattr_name(name) {
        Ok(pair)
    } else if matches!(name, "user." | "trusted." | "security.") {
        Err(KernelError::InvalidValue)
    } else {
        Err(KernelError::NotSupported)
    }
}

pub(crate) fn ftype_to_vfs(ft: u8, dir: u8, sym: u8) -> elysia_lib::fs::FileType {
    if ft == dir {
        elysia_lib::fs::FileType::Directory
    } else if ft == sym {
        elysia_lib::fs::FileType::Symlink
    } else {
        elysia_lib::fs::FileType::File
    }
}
