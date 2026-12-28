//! Pure-safe `#![no_std]` `devpts` pseudo-filesystem for `/dev/pts`.
//!
//! Exposes a bounded PTY slot allocator and a fixed `/ptmx` character device
//! (`5:2`). Mutating directory operations (`mkdir`, `chmod`) fail closed with
//! [`KernelError::NotPermitted`] (`EPERM`) instead of `ENOSYS`.

use alloc::{boxed::Box, string::ToString, sync::Arc};
use async_trait::async_trait;
use core::any::Any;
use core::time::Duration;
use elysia_core::{
    CpuOps,
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
};
use sync::spinlock::SpinLockIrq as SpinLock;
use vfs::{
    DEVFS_ID, DirStream, Dirent, FileType, Filesystem, Inode, InodeId,
    attr::{FileAttr, FilePermissions},
};

/// Linux `DEVPTS_SUPER_MAGIC`.
pub const DEVPTS_MAGIC: u64 = 0x1CD1;
/// Distinct virtual filesystem ID offset for `devpts`.
pub const DEVPTS_FS_ID: u64 = DEVFS_ID.wrapping_add(0x4000);
/// Hard cap on simultaneously allocated PTY slave indices (`CWE-400`).
pub const DEVPTS_MAX_PTYS: u32 = 1024;
/// Fixed Linux `ptmx` character device descriptor (`major = 5, minor = 2`).
pub const PTMX_DEV: CharDevDescriptor = CharDevDescriptor { major: 5, minor: 2 };

const DEVPTS_BITMAP_WORDS: usize = (DEVPTS_MAX_PTYS as usize) / 64;

struct DevPtsSlots {
    words: [u64; DEVPTS_BITMAP_WORDS],
    active: usize,
}

impl DevPtsSlots {
    const fn new() -> Self {
        Self {
            words: [0; DEVPTS_BITMAP_WORDS],
            active: 0,
        }
    }
}

/// Bounded in-memory `devpts` pseudo-filesystem mounted at `/dev/pts`.
pub struct DevPtsFs<C: CpuOps> {
    root: Arc<DevPtsRoot<C>>,
    ptmx: Arc<DevPtsPtmx>,
    allocated: SpinLock<DevPtsSlots, C>,
}

impl<C: CpuOps + Send + Sync + 'static> DevPtsFs<C> {
    /// Creates a new [`DevPtsFs`] instance containing `/ptmx`.
    #[must_use]
    pub fn new() -> Arc<Self> {
        let ptmx = Arc::new(DevPtsPtmx {
            id: InodeId::from_fsid_and_inodeid(DEVPTS_FS_ID, 1),
        });
        let root = Arc::new(DevPtsRoot {
            id: InodeId::from_fsid_and_inodeid(DEVPTS_FS_ID, 0),
            ptmx: ptmx.clone(),
            _cpu: core::marker::PhantomData,
        });
        Arc::new(Self {
            root,
            ptmx,
            allocated: SpinLock::new(DevPtsSlots::new()),
        })
    }

    /// Allocates the lowest available PTY slave number below [`DEVPTS_MAX_PTYS`].
    pub fn alloc_pty(&self) -> Result<u32> {
        let mut slots = self.allocated.lock_save_irq();
        if slots.active >= DEVPTS_MAX_PTYS as usize {
            return Err(KernelError::NoSpace);
        }
        for (word_idx, word) in slots.words.iter_mut().enumerate() {
            let bit = word.trailing_ones();
            if bit < 64 {
                *word |= 1u64 << bit;
                slots.active += 1;
                return Ok((word_idx as u32) * 64 + bit);
            }
        }
        Err(KernelError::NoSpace)
    }

    /// Releases a previously allocated PTY slave number.
    pub fn release_pty(&self, idx: u32) -> bool {
        if idx >= DEVPTS_MAX_PTYS {
            return false;
        }
        let mut slots = self.allocated.lock_save_irq();
        let word_idx = (idx / 64) as usize;
        let mask = 1u64 << (idx % 64);
        if slots.words[word_idx] & mask != 0 {
            slots.words[word_idx] &= !mask;
            slots.active -= 1;
            true
        } else {
            false
        }
    }

    /// Returns the number of currently allocated PTY slave slots.
    #[must_use]
    pub fn active_ptys(&self) -> usize {
        self.allocated.lock_save_irq().active
    }

    /// Returns the fixed `/ptmx` inode.
    #[must_use]
    pub fn ptmx_inode(&self) -> Arc<dyn Inode> {
        self.ptmx.clone()
    }
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static> Filesystem for DevPtsFs<C> {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(self.root.clone())
    }

    fn id(&self) -> u64 {
        DEVPTS_FS_ID
    }

    fn magic(&self) -> u64 {
        DEVPTS_MAGIC
    }
}

struct DevPtsRoot<C: CpuOps> {
    id: InodeId,
    ptmx: Arc<DevPtsPtmx>,
    _cpu: core::marker::PhantomData<C>,
}

struct DevPtsPtmx {
    id: InodeId,
}

struct DevPtsDirStream {
    emitted: bool,
    ptmx_id: InodeId,
}

#[async_trait]
impl DirStream for DevPtsDirStream {
    async fn next_entry(&mut self) -> Result<Option<Dirent>> {
        if self.emitted {
            return Ok(None);
        }
        self.emitted = true;
        Ok(Some(Dirent {
            id: self.ptmx_id,
            name: "ptmx".to_string(),
            file_type: FileType::CharDevice(PTMX_DEV),
            offset: 1,
        }))
    }
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static> Inode for DevPtsRoot<C> {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        if name == "ptmx" {
            Ok(self.ptmx.clone())
        } else {
            Err(FsError::NotFound.into())
        }
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            id: self.id,
            file_type: FileType::Directory,
            permissions: FilePermissions::from_bits_retain(0o755),
            ..FileAttr::default()
        })
    }

    async fn setattr(&self, _attr: FileAttr) -> Result<()> {
        Err(KernelError::NotPermitted)
    }

    async fn create(
        &self,
        name: &str,
        _file_type: FileType,
        _permissions: FilePermissions,
        _time: Option<Duration>,
    ) -> Result<Arc<dyn Inode>> {
        crate::validate_dev_name(name)?;
        if name == "ptmx" {
            return Err(FsError::AlreadyExists.into());
        }
        Err(KernelError::NotPermitted)
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        Ok(Box::new(DevPtsDirStream {
            emitted: start_offset > 0,
            ptmx_id: self.ptmx.id,
        }))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[async_trait]
impl Inode for DevPtsPtmx {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, _name: &str) -> Result<Arc<dyn Inode>> {
        Err(FsError::NotADirectory.into())
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            id: self.id,
            file_type: FileType::CharDevice(PTMX_DEV),
            permissions: FilePermissions::from_bits_retain(0o666),
            ..FileAttr::default()
        })
    }

    async fn setattr(&self, _attr: FileAttr) -> Result<()> {
        Err(KernelError::NotPermitted)
    }

    async fn create(
        &self,
        _name: &str,
        _file_type: FileType,
        _permissions: FilePermissions,
        _time: Option<Duration>,
    ) -> Result<Arc<dyn Inode>> {
        Err(FsError::NotADirectory.into())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use elysia_core::test::MockCpuOps;

    use super::*;

    type TestDevPts = DevPtsFs<MockCpuOps>;

    #[tokio::test]
    async fn devpts_magic_ptmx_and_eperm_mutations() {
        let fs = TestDevPts::new();
        assert_eq!(fs.magic(), DEVPTS_MAGIC);
        let root = fs.root_inode().await.expect("root");
        let ptmx = root.lookup("ptmx").await.expect("ptmx");
        assert_eq!(
            ptmx.getattr().await.expect("attr").file_type,
            FileType::CharDevice(PTMX_DEV)
        );
        assert_eq!(
            root.create(
                "sub",
                FileType::Directory,
                FilePermissions::from_bits_retain(0o755),
                None
            )
            .await
            .err(),
            Some(KernelError::NotPermitted)
        );
        assert_eq!(
            root.create(
                "ptmx",
                FileType::Directory,
                FilePermissions::from_bits_retain(0o755),
                None
            )
            .await
            .err(),
            Some(FsError::AlreadyExists.into())
        );
        assert_eq!(
            root.setattr(root.getattr().await.expect("attr")).await,
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            ptmx.setattr(ptmx.getattr().await.expect("attr")).await,
            Err(KernelError::NotPermitted)
        );

        let mut s = root.readdir(0).await.expect("readdir");
        assert_eq!(
            s.next_entry().await.expect("e1").map(|d| d.name),
            Some("ptmx".to_string())
        );
        assert!(s.next_entry().await.expect("end").is_none());
    }

    #[test]
    fn devpts_pty_allocation_bounded() {
        let fs = TestDevPts::new();
        for i in 0..DEVPTS_MAX_PTYS {
            assert_eq!(fs.alloc_pty(), Ok(i));
        }
        assert_eq!(fs.active_ptys(), DEVPTS_MAX_PTYS as usize);
        assert_eq!(fs.alloc_pty(), Err(KernelError::NoSpace));
        assert!(fs.release_pty(7));
        assert!(!fs.release_pty(7));
        assert_eq!(fs.alloc_pty(), Ok(7));
    }
}
