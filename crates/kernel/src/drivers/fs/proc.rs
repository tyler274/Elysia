#![allow(clippy::module_name_repetitions)]

mod cmdline;
mod elysia_trace;
mod kallsyms;
mod kdebug;
mod kmsg;
mod meminfo;
mod nvidia;
mod root;
mod stat;
pub(crate) mod task;

use crate::drivers::{Driver, FilesystemDriver};
use crate::fs::VFS;
use crate::process::Task;
use crate::sched::current_work;
use crate::sync::{OnceLock, SpinLock};
use alloc::{
    boxed::Box,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use async_trait::async_trait;
use core::{any::Any, hash::Hasher};
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::attr::{FileAttr, FilePermissions},
    fs::{
        BlockDevice, DirStream, Dirent, FileType, Filesystem, Inode, InodeId, PROCFS_ID,
        SimpleDirStream, SimpleFile,
    },
    proc::caps::CapabilitiesFlags,
};
use log::warn;
use proc_fmt::{MountTable, PROC_SYS_KERNEL_ENTRIES, ProcMapError, SysctlKind};
use root::ProcRootInode;

static MODPROBE_PATH: SpinLock<String> = SpinLock::new(String::new());
static DOMAINNAME: SpinLock<String> = SpinLock::new(String::new());

pub(crate) fn render_mounts(task: Option<&Task>) -> Vec<u8> {
    MountTable::render_mounts(&VFS.snapshot_mount_records(task))
}

pub(crate) fn render_mountinfo(task: Option<&Task>) -> Vec<u8> {
    MountTable::render_mountinfo(&VFS.snapshot_mount_records(task))
}

pub(super) struct ProcTextFile {
    id: InodeId,
    mode: u16,
    reader: fn() -> Vec<u8>,
}

impl ProcTextFile {
    pub(super) fn new(id: InodeId, mode: u16, reader: fn() -> Vec<u8>) -> Arc<Self> {
        Arc::new(Self { id, mode, reader })
    }
}

#[async_trait]
impl SimpleFile for ProcTextFile {
    fn id(&self) -> InodeId {
        self.id
    }
    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            file_type: FileType::File,
            permissions: FilePermissions::from_bits_retain(self.mode),
            ..FileAttr::default()
        })
    }
    async fn read(&self) -> Result<Vec<u8>> {
        Ok((self.reader)())
    }
}

pub(crate) struct ProcSysStaticDir {
    id: InodeId,
    is_kernel: bool,
}

impl ProcSysStaticDir {
    pub(crate) fn new(id: InodeId, is_kernel: bool) -> Self {
        Self { id, is_kernel }
    }
}

#[async_trait]
impl Inode for ProcSysStaticDir {
    fn id(&self) -> InodeId {
        self.id
    }
    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        if !self.is_kernel {
            return (name == "kernel")
                .then(|| {
                    let id =
                        InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&["sys", "kernel"]));
                    Arc::new(Self::new(id, true)) as Arc<dyn Inode>
                })
                .ok_or_else(|| FsError::NotFound.into());
        }
        let kind = SysctlKind::from_name(name).ok_or(FsError::NotFound)?;
        let id = InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&["sys", "kernel", name]));
        Ok(Arc::new(ProcSysctlFile { id, kind }))
    }
    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            file_type: FileType::Directory,
            permissions: FilePermissions::from_bits_retain(0o555),
            ..FileAttr::default()
        })
    }
    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let names = if self.is_kernel {
            PROC_SYS_KERNEL_ENTRIES
        } else {
            &["kernel"][..]
        };
        let ft = if self.is_kernel {
            FileType::File
        } else {
            FileType::Directory
        };
        let entries = names
            .iter()
            .enumerate()
            .map(|(i, &n)| {
                let s = ["sys", "kernel", n];
                let k = if self.is_kernel { &s[..] } else { &s[..2] };
                let id = InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(k));
                Dirent::new(n.to_string(), id, ft, (i + 1) as u64)
            })
            .collect();
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct ProcSysctlFile {
    id: InodeId,
    kind: SysctlKind,
}

impl ProcSysctlFile {
    fn with_slot<R>(k: SysctlKind, f: impl FnOnce(&mut String) -> R) -> R {
        match k {
            SysctlKind::Modprobe => f(&mut MODPROBE_PATH.lock_save_irq()),
            SysctlKind::Domainname => f(&mut DOMAINNAME.lock_save_irq()),
            SysctlKind::Hostname => {
                let h = current_work().uts_hostname.lock_save_irq().clone();
                f(&mut h.lock_save_irq())
            }
        }
    }
    fn require_admin() -> Result<()> {
        current_work()
            .creds
            .lock_save_irq()
            .caps()
            .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)
    }
}

#[async_trait]
impl Inode for ProcSysctlFile {
    fn id(&self) -> InodeId {
        self.id
    }
    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        Ok(Self::with_slot(self.kind, |s| {
            self.kind.read_into(s, offset, buf)
        }))
    }
    async fn write_at(&self, _offset: u64, buf: &[u8]) -> Result<usize> {
        Self::require_admin()?;
        let val = self.kind.validate_write(buf).map_err(|e| match e {
            ProcMapError::InvalidValue => KernelError::InvalidValue,
            ProcMapError::NotPermitted => KernelError::NotPermitted,
        })?;
        Self::with_slot(self.kind, |s| *s = val);
        Ok(buf.len())
    }
    async fn truncate(&self, len: u64) -> Result<()> {
        if len != 0 {
            return Err(KernelError::InvalidValue);
        }
        Self::require_admin()?;
        Self::with_slot(self.kind, String::clear);
        Ok(())
    }
    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            file_type: FileType::File,
            permissions: FilePermissions::from_bits_retain(0o644),
            ..FileAttr::default()
        })
    }
    async fn lookup(&self, _name: &str) -> Result<Arc<dyn Inode>> {
        Err(FsError::NotADirectory.into())
    }
    async fn readdir(&self, _start_offset: u64) -> Result<Box<dyn DirStream>> {
        Err(FsError::NotADirectory.into())
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Deterministically generates an inode ID for the given path segments within the procfs filesystem.
fn get_inode_id(path_segments: &[&str]) -> u64 {
    let mut hasher = rustc_hash::FxHasher::default();
    // Ensure non-collision if other filesystems also use this method
    hasher.write(b"procfs");
    for segment in path_segments {
        hasher.write(segment.as_bytes());
    }
    let hash = hasher.finish();
    assert_ne!(hash, 0, "Generated inode ID cannot be zero");
    hash
}

pub struct ProcFs {
    root: Arc<ProcRootInode>,
}

impl ProcFs {
    fn new() -> Arc<Self> {
        let root_inode = Arc::new(ProcRootInode::new());
        Arc::new(Self { root: root_inode })
    }
}

#[async_trait]
impl Filesystem for ProcFs {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(self.root.clone())
    }

    fn id(&self) -> u64 {
        PROCFS_ID
    }

    fn magic(&self) -> u64 {
        0x9fa0 // procfs magic number
    }
}

static PROCFS_INSTANCE: OnceLock<Arc<ProcFs>> = OnceLock::new();

/// Initializes and/or returns the global singleton [`ProcFs`] instance.
/// This is the main entry point for the rest of the kernel to interact with procfs.
pub fn procfs() -> Arc<ProcFs> {
    PROCFS_INSTANCE
        .get_or_init(|| {
            log::info!("procfs initialized");
            ProcFs::new()
        })
        .clone()
}

pub struct ProcFsDriver;

impl ProcFsDriver {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Driver for ProcFsDriver {
    fn name(&self) -> &'static str {
        "procfs"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for ProcFsDriver {
    async fn construct(
        &self,
        _fs_id: u64,
        device: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        if device.is_some() {
            warn!("procfs should not be constructed with a block device");
            return Err(KernelError::InvalidValue);
        }
        Ok(procfs())
    }
}
