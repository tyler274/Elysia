#![allow(clippy::module_name_repetitions)]

mod elysia_trace;
mod kdebug;
mod root;
pub(crate) mod task;

pub(super) mod nvidia;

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
use core::{
    any::Any,
    hash::Hasher,
    pin::Pin,
    task::{Context, Poll},
};
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::attr::{FileAttr, FilePermissions},
    fs::{
        BlockDevice, DirStream, Dirent, FileType, Filesystem, Inode, InodeId, PROCFS_ID,
        SimpleDirStream, SimpleFile,
    },
    proc::caps::CapabilitiesFlags,
    sync::waker_set::{OVERFLOW_TOKEN, WakerSet},
};
use log::warn;
use proc_fmt::{MountCursor, MountGeneration, MountTable, ProcMapError, SysctlKind};
use root::ProcRootInode;

static MODPROBE_PATH: SpinLock<String> = SpinLock::new(String::new());
static DOMAINNAME: SpinLock<String> = SpinLock::new(String::new());
static MOUNT_GEN: MountGeneration = MountGeneration::new();
static MOUNT_WAKERS: OnceLock<SpinLock<WakerSet>> = OnceLock::new();

fn mount_wakers() -> &'static SpinLock<WakerSet> {
    MOUNT_WAKERS.get_or_init(|| SpinLock::new(WakerSet::new()))
}

fn take_mount_token(slot: &mut Option<u64>) {
    let removed = slot
        .take()
        .and_then(|tok| mount_wakers().lock_save_irq().take_token(tok));
    drop(removed);
}

/// Advances the mount-table generation counter and wakes any `/proc/self/mountinfo`
/// or `/proc/mounts` `POLLPRI` waiters outside the waker-set lock.
pub fn notify_mountinfo_changed() {
    MOUNT_GEN.bump();
    let waiters = mount_wakers().lock_save_irq().take_all();
    for (_, (waker, ())) in waiters {
        waker.wake();
    }
}

pub(crate) fn mountinfo_cursor_for(inode: &Arc<dyn Inode>) -> Option<Arc<MountCursor>> {
    let any = inode.as_any();
    let is_mount_file = any
        .downcast_ref::<ProcTextFile>()
        .is_some_and(|f| f.is_mounts)
        || any
            .downcast_ref::<task::task_file::ProcTaskFileInode>()
            .is_some_and(task::task_file::ProcTaskFileInode::is_mountinfo);
    is_mount_file.then(|| Arc::new(MOUNT_GEN.new_cursor()))
}

struct MountinfoPriFuture {
    cursor: Arc<MountCursor>,
    token: Option<u64>,
    consume: bool,
}

impl Future for MountinfoPriFuture {
    type Output = Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if MOUNT_GEN.poll_cursor(&self.cursor, self.consume).is_some() {
            take_mount_token(&mut self.token);
            return Poll::Ready(Ok(()));
        }
        let new_tok = match self.token {
            Some(old) => mount_wakers()
                .lock_save_irq()
                .refresh_or_register(old, cx.waker())
                .unwrap_or_else(|| {
                    cx.waker().wake_by_ref();
                    OVERFLOW_TOKEN
                }),
            None => mount_wakers().lock_save_irq().register(cx.waker()),
        };
        let old_removed = self
            .token
            .replace(new_tok)
            .filter(|&old| old != new_tok)
            .and_then(|old| mount_wakers().lock_save_irq().take_token(old));
        drop(old_removed);
        if MOUNT_GEN.poll_cursor(&self.cursor, self.consume).is_some() {
            take_mount_token(&mut self.token);
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}

impl Drop for MountinfoPriFuture {
    fn drop(&mut self) {
        take_mount_token(&mut self.token);
    }
}

pub(crate) fn wait_mountinfo_changed(
    cursor: Arc<MountCursor>,
    consume: bool,
) -> impl Future<Output = Result<()>> + Send + 'static {
    MountinfoPriFuture {
        cursor,
        token: None,
        consume,
    }
}

/// Maps a pure-safe [`ProcMapError`] into [`KernelError`].
pub(super) fn map_proc_err(err: ProcMapError) -> KernelError {
    match err {
        ProcMapError::InvalidValue => KernelError::InvalidValue,
        ProcMapError::NotPermitted => KernelError::NotPermitted,
    }
}

pub(crate) fn render_mounts(task: Option<&Task>) -> Vec<u8> {
    MountTable::render_mounts(&VFS.snapshot_mount_records(task))
}

pub(crate) fn render_mountinfo(task: Option<&Task>) -> Vec<u8> {
    MountTable::render_mountinfo(&VFS.snapshot_mount_records(task))
}

pub(super) enum ProcReader {
    Bytes(fn() -> Vec<u8>),
    Fallible(fn() -> Result<Vec<u8>>),
}

pub(super) struct ProcTextFile {
    id: InodeId,
    mode: u16,
    is_mounts: bool,
    reader: ProcReader,
}

impl ProcTextFile {
    pub(super) fn new(id: InodeId, mode: u16, reader: fn() -> Vec<u8>) -> Arc<Self> {
        Self::with_reader(id, mode, false, ProcReader::Bytes(reader))
    }

    pub(super) fn new_fallible(
        id: InodeId,
        mode: u16,
        reader: fn() -> Result<Vec<u8>>,
    ) -> Arc<Self> {
        Self::with_reader(id, mode, false, ProcReader::Fallible(reader))
    }

    pub(super) fn new_mounts(id: InodeId) -> Arc<Self> {
        Self::with_reader(
            id,
            0o444,
            true,
            ProcReader::Bytes(|| render_mounts(Some(&current_work()))),
        )
    }

    fn with_reader(id: InodeId, mode: u16, is_mounts: bool, reader: ProcReader) -> Arc<Self> {
        Arc::new(Self {
            id,
            mode,
            is_mounts,
            reader,
        })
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
        match self.reader {
            ProcReader::Bytes(r) => Ok(r()),
            ProcReader::Fallible(r) => r(),
        }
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
        let (names, is_dir) = proc_fmt::task_fmt::proc_sys_dir_entries(self.is_kernel);
        let ft = if is_dir {
            FileType::Directory
        } else {
            FileType::File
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
        let val = self.kind.validate_write(buf).map_err(map_proc_err)?;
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
    hasher.write(b"procfs");
    path_segments
        .iter()
        .for_each(|s| hasher.write(s.as_bytes()));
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
