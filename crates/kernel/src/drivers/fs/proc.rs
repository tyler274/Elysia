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
use proc_fmt::{
    BOOT_ID_UUID_LEN, MountCursor, MountGeneration, MountTable, ProcMapError, ProcSysChild,
    ProcSysDir, SysctlKind, format_boot_id_v4, task_fmt::copy_slice_at,
};
use root::ProcRootInode;

static MODPROBE_PATH: SpinLock<String> = SpinLock::new(String::new());
static BOOT_ID: OnceLock<[u8; BOOT_ID_UUID_LEN]> = OnceLock::new();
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
        if let Some(old) = self.token.replace(new_tok)
            && old != new_tok
        {
            take_mount_token(&mut Some(old));
        }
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

pub(super) fn static_attr(file_type: FileType, mode: u16) -> FileAttr {
    FileAttr {
        file_type,
        permissions: FilePermissions::from_bits_retain(mode),
        ..FileAttr::default()
    }
}

pub(super) fn dirent_for(name: &str, id: InodeId, is_dir: bool, off: u64) -> Dirent {
    let ft = if is_dir {
        FileType::Directory
    } else {
        FileType::File
    };
    Dirent::new(name.to_string(), id, ft, off)
}

#[async_trait]
impl SimpleFile for ProcTextFile {
    fn id(&self) -> InodeId {
        self.id
    }
    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            id: self.id,
            ..static_attr(FileType::File, self.mode)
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
    dir: ProcSysDir,
}

impl ProcSysStaticDir {
    pub(crate) fn new(id: InodeId, dir: ProcSysDir) -> Self {
        Self { id, dir }
    }
}

#[async_trait]
impl Inode for ProcSysStaticDir {
    fn id(&self) -> InodeId {
        self.id
    }
    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        if name == ".." && matches!(self.dir, ProcSysDir::Root | ProcSysDir::Net) {
            return Ok(Arc::new(ProcRootInode::new()));
        }
        let child = self.dir.lookup(name).ok_or(FsError::NotFound)?;
        let id = proc_id(child.segments());
        match child {
            ProcSysChild::Dir(dir) => Ok(Arc::new(Self { id, dir })),
            ProcSysChild::Sysctl(kind) => Ok(Arc::new(ProcSysctlFile { id, kind })),
        }
    }
    async fn getattr(&self) -> Result<FileAttr> {
        Ok(static_attr(FileType::Directory, 0o555))
    }
    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let entries = self
            .dir
            .entries()
            .iter()
            .enumerate()
            .map(|(i, &(n, c))| dirent_for(n, proc_id(c.segments()), c.is_dir(), (i + 1) as u64))
            .collect();
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

async fn boot_id_bytes() -> &'static [u8; BOOT_ID_UUID_LEN] {
    if let Some(id) = BOOT_ID.get() {
        return id;
    }
    let mut entropy = [0u8; 16];
    crate::kernel::rand::fill_random_bytes(&mut entropy).await;
    let _ = BOOT_ID.set(format_boot_id_v4(entropy));
    BOOT_ID.get().expect("boot_id initialized")
}

struct ProcSysctlFile {
    id: InodeId,
    kind: SysctlKind,
}

impl ProcSysctlFile {
    fn with_slot<R>(k: SysctlKind, f: impl FnOnce(&mut String) -> R) -> Option<R> {
        Some(match k {
            SysctlKind::Modprobe => f(&mut MODPROBE_PATH.lock_save_irq()),
            SysctlKind::Domainname => {
                let d = current_work().uts_domainname.lock_save_irq().clone();
                f(&mut d.lock_save_irq())
            }
            SysctlKind::Hostname => {
                let h = current_work().uts_hostname.lock_save_irq().clone();
                f(&mut h.lock_save_irq())
            }
            _ => return None,
        })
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
        if self.kind == SysctlKind::BootId {
            return Ok(copy_slice_at(boot_id_bytes().await, offset, buf));
        }
        if let Some(out) = self.kind.read_value() {
            return Ok(copy_slice_at(&out, offset, buf));
        }
        Ok(Self::with_slot(self.kind, |s| self.kind.read_into(s, offset, buf)).unwrap_or(0))
    }
    async fn write_at(&self, _offset: u64, buf: &[u8]) -> Result<usize> {
        Self::require_admin()?;
        if self.kind.write_numeric(buf).map_err(map_proc_err)? {
            return Ok(buf.len());
        }
        let val = self.kind.validate_write(buf).map_err(map_proc_err)?;
        Self::with_slot(self.kind, |s| *s = val);
        Ok(buf.len())
    }
    async fn truncate(&self, len: u64) -> Result<()> {
        if self.kind.is_read_only() {
            return Err(KernelError::NotPermitted);
        }
        if len != 0 {
            return Err(KernelError::InvalidValue);
        }
        Self::require_admin()?;
        Self::with_slot(self.kind, String::clear);
        Ok(())
    }
    async fn getattr(&self) -> Result<FileAttr> {
        Ok(static_attr(FileType::File, self.kind.mode()))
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

/// Returns the deterministic procfs [`InodeId`] for `path_segments`.
pub(super) fn proc_id(path_segments: &[&str]) -> InodeId {
    let mut hasher = rustc_hash::FxHasher::default();
    hasher.write(b"procfs");
    for s in path_segments {
        hasher.write(s.as_bytes());
    }
    let hash = hasher.finish();
    assert_ne!(hash, 0, "Generated inode ID cannot be zero");
    InodeId::from_fsid_and_inodeid(PROCFS_ID, hash)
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
