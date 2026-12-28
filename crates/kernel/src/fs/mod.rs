use crate::clock::realtime::date;
use crate::{
    drivers::{DM, Driver},
    process::{
        Task,
        inotify::{notify_create, notify_delete, notify_delete_self, notify_modify, notify_move},
        landlock,
    },
    sync::{AsyncMutexGuard, Mutex, SpinLock},
};
use alloc::{
    borrow::ToOwned,
    boxed::Box,
    collections::{btree_map::BTreeMap, btree_set::BTreeSet},
    sync::Arc,
    vec::Vec,
};
use async_trait::async_trait;
use core::any::Any;
use core::sync::atomic::{AtomicU64, Ordering};
use dir::DirFile;
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::{
        BlockDevice, FS_ID_START, FileType, Filesystem, Inode, InodeId, OpenFlags,
        attr::FilePermissions, path::Path,
    },
    proc::caps::CapabilitiesFlags,
};
use open_file::OpenFile;
use proc_fmt::{MountMeta, MountRecord, MountTable};
use reg::RegFile;
use security::landlock::{
    EXECUTE, MAKE_DIR, MAKE_REG, MAKE_SYM, READ_FILE, REMOVE_DIR, REMOVE_FILE, open_access,
};

pub mod dir;
pub mod eventfd;
pub mod fops;
pub mod memfd;
pub mod open_file;
pub mod pipe;
pub mod reg;
pub mod syscalls;
pub mod xattr_fallback;

const MAX_SYMLINK: u32 = 40;

/// A dummy inode used as a placeholder before the root filesystem is mounted.
pub struct DummyInode {}

impl Inode for DummyInode {
    fn id(&self) -> InodeId {
        InodeId::dummy()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Per-task private mount namespace (`mount_point InodeId -> target root Inode`).
pub type MountNamespace = BTreeMap<InodeId, Arc<dyn Inode>>;

/// Represents a mounted filesystem.
struct Mount {
    fs: Arc<dyn Filesystem>,
    root_inode: Arc<dyn Inode>,
    is_bind: bool,
}

/// This trait represents a type of filesystem, like "ext4" or "tmpfs". It acts
/// as a factory for creating mounted instances.
#[async_trait]
pub trait FilesystemDriver: Driver + Send + Sync {
    async fn construct(
        &self,
        fs_id: u64,
        blk_dev: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>>;

    async fn construct_with_options(
        &self,
        fs_id: u64,
        blk_dev: Option<Box<dyn BlockDevice>>,
        _options: Option<&str>,
    ) -> Result<Arc<dyn Filesystem>> {
        self.construct(fs_id, blk_dev).await
    }
}

/// The internal state of the VFS.
///
/// This struct consolidates the filesystem-wide collections (the list of all
/// registered filesystem instances and the mapping of mount points).
struct VfsState {
    /// A map from an InodeId of a directory to the Mount that is mounted there.
    mounts: BTreeMap<InodeId, Mount>,
    /// A map from a filesystem ID to the corresponding filesystem instance.
    filesystems: BTreeMap<u64, Arc<dyn Filesystem>>,
    /// Filesystem IDs mounted with `MS_NOEXEC`.
    noexec_fs_ids: BTreeSet<u64>,
    /// Bounded mount metadata for `/proc/mounts` and `/proc/<pid>/mountinfo`.
    mount_table: MountTable,
}

fn mp_key(id: InodeId) -> (u64, u64) {
    (id.fs_id(), id.inode_id())
}

impl VfsState {
    /// Creates a new, empty VfsState.
    const fn new() -> Self {
        Self {
            mounts: BTreeMap::new(),
            filesystems: BTreeMap::new(),
            noexec_fs_ids: BTreeSet::new(),
            mount_table: MountTable::new(),
        }
    }

    fn record_mount(
        &mut self,
        mp: InodeId,
        fs_id: u64,
        magic: u64,
        fstype: Option<&str>,
        mount_point: Option<&str>,
    ) {
        let noexec = self.noexec_fs_ids.contains(&fs_id);
        self.mount_table.record(MountMeta {
            mount_point_key: mp_key(mp),
            fs_id,
            magic,
            fstype,
            mount_point,
            source: None,
            noexec,
        });
    }

    /// Registers a new filesystem and its mount point.
    fn add_mount(&mut self, mount_point_id: InodeId, mount: Mount) {
        let fs_id = mount.fs.id();
        let magic = mount.fs.magic();
        self.filesystems.insert(fs_id, mount.fs.clone());
        self.mounts.insert(mount_point_id, mount);
        if !self.mount_table.contains(&mp_key(mount_point_id)) {
            self.record_mount(mount_point_id, fs_id, magic, None, None);
        }
    }

    /// Removes a mount by mount-point `InodeId` or mounted `root_inode` `InodeId`.
    fn remove_mount_by_target(&mut self, target_id: InodeId) -> Option<()> {
        let key = if self.mounts.contains_key(&target_id) {
            target_id
        } else {
            *self
                .mounts
                .iter()
                .find(|(_, m)| m.root_inode.id() == target_id)
                .map(|(k, _)| k)?
        };
        let mount = self.mounts.remove(&key)?;
        self.mount_table.remove(&mp_key(key));
        if !mount.is_bind {
            let fs_id = mount.fs.id();
            let still_used = self.mounts.values().any(|m| m.fs.id() == fs_id);
            if !still_used {
                self.filesystems.remove(&fs_id);
            }
        }
        Some(())
    }

    /// Checks if an inode is a mount point and returns the root inode of the
    /// mounted filesystem if it is.
    fn get_mount_root(&self, inode_id: &InodeId) -> Option<Arc<dyn Inode>> {
        self.mounts
            .get(inode_id)
            .map(|mount| mount.root_inode.clone())
    }

    fn get_fs(&self, inode_id: InodeId) -> Option<Arc<dyn Filesystem>> {
        self.filesystems.get(&inode_id.fs_id()).cloned()
    }
}

#[allow(clippy::upper_case_acronyms)]
pub struct VFS {
    next_fs_id: AtomicU64,
    state: SpinLock<VfsState>,
    root_inode: SpinLock<Option<Arc<dyn Inode>>>,
    /// Held across each rename or exchange.
    moves: Mutex<()>,
    /// Odd while a move is in progress; bumped twice per move.
    move_seq: AtomicU64,
}

/// Ends a move begun by [`VFS::begin_move`], including on error.
struct MoveGuard<'a> {
    vfs: &'a VFS,
    _lock: AsyncMutexGuard<'a, ()>,
}

impl Drop for MoveGuard<'_> {
    fn drop(&mut self) {
        self.vfs.move_seq.fetch_add(1, Ordering::SeqCst);
    }
}

impl VFS {
    const fn new() -> Self {
        Self {
            next_fs_id: AtomicU64::new(FS_ID_START),
            state: SpinLock::new(VfsState::new()),
            root_inode: SpinLock::new(None),
            moves: Mutex::new(()),
            move_seq: AtomicU64::new(0),
        }
    }

    /// Registers a kernel-only filesystem without exposing a userspace mount.
    pub(crate) fn register_internal_fs(&self, fs: Arc<dyn Filesystem>) {
        assert!(fs.id() < FS_ID_START);
        self.state.lock_save_irq().filesystems.insert(fs.id(), fs);
    }

    /// Creates an instance of a filesystem from a registered driver.
    pub(crate) async fn create_fs_instance_with_options(
        &self,
        driver_name: &str,
        blkdev: Option<Box<dyn BlockDevice>>,
        options: Option<&str>,
    ) -> Result<Arc<dyn Filesystem>> {
        let driver = DM
            .lock_save_irq()
            .find_by_name(driver_name)
            .ok_or(FsError::DriverNotFound)?
            .as_filesystem_driver()
            .ok_or(FsError::DriverNotFound)?;
        let id = self.next_fs_id.fetch_add(1, Ordering::SeqCst);
        driver.construct_with_options(id, blkdev, options).await
    }

    pub async fn mount_root(
        &self,
        driver_name: &str,
        blkdev: Option<Box<dyn BlockDevice>>,
    ) -> Result<()> {
        let fs = self
            .create_fs_instance_with_options(driver_name, blkdev, None)
            .await?;
        self.mount_root_fs(fs).await
    }

    #[cfg(target_arch = "x86_64")]
    pub async fn mount_root_with_options(
        &self,
        driver_name: &str,
        blkdev: Option<Box<dyn BlockDevice>>,
        options: Option<&str>,
    ) -> Result<()> {
        let fs = self
            .create_fs_instance_with_options(driver_name, blkdev, options)
            .await?;
        self.mount_root_fs(fs).await
    }

    pub async fn mount_root_fs(&self, fs: Arc<dyn Filesystem>) -> Result<()> {
        let root_inode = fs.root_inode().await?;
        let (fs_id, magic) = (fs.id(), fs.magic());
        let mut st = self.state.lock_save_irq();
        st.add_mount(
            root_inode.id(),
            Mount {
                fs,
                root_inode: root_inode.clone(),
                is_bind: false,
            },
        );
        st.record_mount(root_inode.id(), fs_id, magic, None, Some("/"));
        drop(st);
        *self.root_inode.lock_save_irq() = Some(root_inode);
        Ok(())
    }

    /// Allocates a unique filesystem identifier for direct driver mounts.
    #[cfg(target_arch = "x86_64")]
    pub fn alloc_fs_id(&self) -> u64 {
        self.next_fs_id.fetch_add(1, Ordering::SeqCst)
    }

    /// Snapshots all currently active global mounts into a `MountNamespace`.
    pub fn snapshot_mounts(&self) -> MountNamespace {
        self.state
            .lock_save_irq()
            .mounts
            .iter()
            .map(|(&k, m)| (k, m.root_inode.clone()))
            .collect()
    }

    /// Updates the display path and source recorded for `mount_point_id`.
    #[cfg(target_arch = "x86_64")]
    pub fn set_mount_label(&self, mount_point_id: InodeId, mount_point: &str, source: &str) {
        self.state.lock_save_irq().mount_table.set_label(
            &mp_key(mount_point_id),
            mount_point,
            source,
        );
    }

    /// Snapshots mount records visible to `task` (respecting private `CLONE_NEWNS`).
    pub fn snapshot_mount_records(&self, task: Option<&Task>) -> Vec<MountRecord> {
        let ns_keys: Option<BTreeSet<(u64, u64)>> = task.and_then(|t| {
            let ns = t.mount_ns.lock_save_irq().as_ref().cloned()?;
            Some(ns.lock_save_irq().keys().copied().map(mp_key).collect())
        });
        self.state
            .lock_save_irq()
            .mount_table
            .snapshot(|key, mp| match &ns_keys {
                Some(keys) => mp == "/" || keys.contains(key),
                None => true,
            })
    }

    fn lookup_mount_root(
        &self,
        inode_id: &InodeId,
        task: Option<&Arc<Task>>,
    ) -> Option<Arc<dyn Inode>> {
        if let Some(task) = task
            && let Some(ns) = task.mount_ns.lock_save_irq().as_ref().cloned()
        {
            return ns.lock_save_irq().get(inode_id).cloned();
        }
        self.state.lock_save_irq().get_mount_root(inode_id)
    }

    pub async fn mount(
        &self,
        mount_point: Arc<dyn Inode>,
        driver_name: &str,
        blkdev: Option<Box<dyn BlockDevice>>,
    ) -> Result<()> {
        if mount_point.getattr().await?.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }
        let fs = self
            .create_fs_instance_with_options(driver_name, blkdev, None)
            .await?;
        let (fs_id, magic, mp_id) = (fs.id(), fs.magic(), mount_point.id());
        let root_inode = fs.root_inode().await?;
        let mut st = self.state.lock_save_irq();
        st.add_mount(
            mp_id,
            Mount {
                fs,
                root_inode,
                is_bind: false,
            },
        );
        st.record_mount(mp_id, fs_id, magic, Some(driver_name), None);
        Ok(())
    }

    /// Mounts a filesystem with optional mount options and `MS_NOEXEC` enforcement
    /// inside `task`'s active mount namespace (or the global mount table if
    /// `task` has not unshared `CLONE_NEWNS`).
    pub(crate) async fn attach_fs_at(
        &self,
        mount_point: Arc<dyn Inode>,
        fs: Arc<dyn Filesystem>,
        driver_name: Option<&str>,
        noexec: bool,
        task: &Arc<Task>,
    ) -> Result<()> {
        if mount_point.getattr().await?.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }
        let (fs_id, magic, mount_point_id) = (fs.id(), fs.magic(), mount_point.id());
        let root_inode = fs.root_inode().await?;
        if noexec {
            self.state.lock_save_irq().noexec_fs_ids.insert(fs_id);
        }
        if let Some(ns) = task.mount_ns.lock_save_irq().as_ref().cloned() {
            let mut st = self.state.lock_save_irq();
            st.filesystems.insert(fs_id, fs);
            st.record_mount(mount_point_id, fs_id, magic, driver_name, None);
            drop(st);
            ns.lock_save_irq().insert(mount_point_id, root_inode);
        } else {
            let mut st = self.state.lock_save_irq();
            st.add_mount(
                mount_point_id,
                Mount {
                    fs,
                    root_inode,
                    is_bind: false,
                },
            );
            st.record_mount(mount_point_id, fs_id, magic, driver_name, None);
        }
        Ok(())
    }

    pub async fn mount_with_options_and_flags(
        &self,
        mount_point: Arc<dyn Inode>,
        driver_name: &str,
        blkdev: Option<Box<dyn BlockDevice>>,
        options: Option<&str>,
        noexec: bool,
        task: &Arc<Task>,
    ) -> Result<()> {
        let fs = self
            .create_fs_instance_with_options(driver_name, blkdev, options)
            .await?;
        self.attach_fs_at(mount_point, fs, Some(driver_name), noexec, task)
            .await
    }

    /// Returns `true` if `fs_id` was mounted with `MS_NOEXEC`.
    #[inline]
    pub fn is_noexec_fs(&self, fs_id: u64) -> bool {
        self.state.lock_save_irq().noexec_fs_ids.contains(&fs_id)
    }

    /// Creates a bind mount (`MS_BIND`) from `target_inode` onto `mount_point`.
    pub async fn bind_mount(
        &self,
        mount_point: Arc<dyn Inode>,
        target_inode: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<()> {
        let mount_point_id = mount_point.id();
        let ns_opt = task.mount_ns.lock_save_irq().as_ref().cloned();
        if let Some(ns) = ns_opt {
            ns.lock_save_irq().insert(mount_point_id, target_inode);
            return Ok(());
        }
        let fs = self.get_fs(target_inode.clone()).await?;
        let mount = Mount {
            fs,
            root_inode: target_inode,
            is_bind: true,
        };
        self.state
            .lock_save_irq()
            .mounts
            .insert(mount_point_id, mount);
        Ok(())
    }

    /// Unmounts a filesystem or bind mount matching `target_inode`.
    pub async fn unmount(&self, target_inode: Arc<dyn Inode>, task: &Arc<Task>) -> Result<()> {
        let _ = self.sync(target_inode.clone()).await;
        let target_id = target_inode.id();
        let ns_opt = task.mount_ns.lock_save_irq().as_ref().cloned();
        if let Some(ns) = ns_opt {
            let mut ns_guard = ns.lock_save_irq();
            if ns_guard.remove(&target_id).is_some() {
                return Ok(());
            }
            if let Some(key) = ns_guard
                .iter()
                .find(|(_, root)| root.id() == target_id)
                .map(|(k, _)| *k)
            {
                ns_guard.remove(&key);
                return Ok(());
            }
            return Err(FsError::NotFound.into());
        }

        self.state
            .lock_save_irq()
            .remove_mount_by_target(target_id)
            .ok_or(FsError::NotFound)?;

        Ok(())
    }

    pub async fn get_fs(&self, inode: Arc<dyn Inode>) -> Result<Arc<dyn Filesystem>> {
        self.state
            .lock_save_irq()
            .get_fs(inode.id())
            .ok_or(KernelError::from(FsError::NoDevice))
    }

    /// Resolves `path` from `root` (or task root when absolute).
    pub async fn resolve_path(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<Arc<dyn Inode>> {
        let r = if path.is_absolute() {
            task.root.lock_save_irq().0.clone()
        } else {
            root
        };
        self.resolve_path_internal(path, r, true, Some(task)).await
    }

    pub async fn resolve_path_nofollow(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<Arc<dyn Inode>> {
        let r = if path.is_absolute() {
            task.root.lock_save_irq().0.clone()
        } else {
            root
        };
        self.resolve_path_internal(path, r, false, Some(task)).await
    }

    pub async fn resolve_path_absolute(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
    ) -> Result<Arc<dyn Inode>> {
        let r = if path.is_absolute() {
            self.root_inode
                .lock_save_irq()
                .as_ref()
                .cloned()
                .ok_or(FsError::NotFound)?
        } else {
            root
        };
        self.resolve_path_internal(path, r, true, None).await
    }

    async fn resolve_path_internal(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        follow_last_sym: bool,
        task: Option<&Arc<Task>>,
    ) -> Result<Arc<dyn Inode>> {
        let (mut chain, _) = self.walk(path, root, follow_last_sym, task).await?;
        Ok(chain.pop().unwrap())
    }

    async fn walk(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        follow_last_sym: bool,
        task: Option<&Arc<Task>>,
    ) -> Result<(Vec<Arc<dyn Inode>>, Option<Arc<OpenFile>>)> {
        let mut chain = Vec::new();
        let mut current_inode = root;
        let mut symlink_count = 0;
        let mut components: Vec<_> = path
            .as_str()
            .split('/')
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .rev()
            .collect();

        while let Some(component) = components.pop() {
            if let Some(mount_root) = self.lookup_mount_root(&current_inode.id(), task) {
                if !Arc::ptr_eq(&mount_root, &current_inode) {
                    chain.push(current_inode);
                }
                current_inode = mount_root;
            }
            if current_inode.getattr().await?.file_type != FileType::Directory {
                return Err(FsError::NotADirectory.into());
            }
            if component == "." {
                continue;
            }
            let next_inode = current_inode.lookup(&component).await?;
            let attr = next_inode.getattr().await?;
            if attr.file_type == FileType::Symlink && (follow_last_sym || !components.is_empty()) {
                if task.is_some_and(|t| crate::process::capsicum::mode(&t.process).is_on()) {
                    return Err(KernelError::NotCapable);
                }
                symlink_count += 1;
                if symlink_count > MAX_SYMLINK {
                    return Err(FsError::Loop.into());
                }
                if let Some(pf) = next_inode
                    .as_any()
                    .downcast_ref::<crate::drivers::fs::proc::task::fd::ProcFdFile>()
                    && components.is_empty()
                {
                    let file = pf.target_file()?;
                    if let Some(target) = file.inode() {
                        chain.clear();
                        if path.as_str().ends_with('/')
                            && target.getattr().await?.file_type != FileType::Directory
                        {
                            return Err(FsError::NotADirectory.into());
                        }
                        chain.push(target);
                        return Ok((chain, Some(file)));
                    }
                    if path.as_str().ends_with('/') {
                        return Err(FsError::NotADirectory.into());
                    }
                    chain.push(next_inode);
                    return Ok((chain, Some(file)));
                }
                if let Some(target) = next_inode.follow_link().await? {
                    chain.clear();
                    current_inode = target;
                    continue;
                }
                let target = next_inode.readlink().await?;
                if target.as_str().ends_with('/') {
                    components.push(".".to_owned());
                }
                components.extend(
                    target
                        .as_str()
                        .split('/')
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .rev(),
                );
                if target.is_absolute() {
                    chain.clear();
                    current_inode = self.root_inode.lock_save_irq().as_ref().unwrap().clone();
                }
                continue;
            }
            if component == ".." {
                chain.clear();
            } else {
                chain.push(current_inode);
            }
            current_inode = next_inode;
        }
        if let Some(mount_root) = self.lookup_mount_root(&current_inode.id(), task) {
            if !Arc::ptr_eq(&mount_root, &current_inode) {
                chain.push(current_inode);
            }
            current_inode = mount_root;
        }
        if path.as_str().ends_with('/')
            && current_inode.getattr().await?.file_type != FileType::Directory
        {
            return Err(FsError::NotADirectory.into());
        }
        chain.push(current_inode);
        Ok((chain, None))
    }

    pub(crate) async fn walk_stable(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        follow_last_sym: bool,
        task: &Arc<Task>,
    ) -> Result<(Vec<Arc<dyn Inode>>, Option<Arc<OpenFile>>)> {
        let task_root = task.root.lock_save_irq().0.clone();
        let (root, cwd) = if path.is_absolute() {
            (task_root.clone(), None)
        } else {
            let (inode, at) = task.cwd.lock_save_irq().clone();
            let cwd = Arc::ptr_eq(&inode, &root).then_some(at);
            (root, cwd)
        };
        let cwd = cwd.as_deref();
        for _ in 0..4 {
            let seq = self.move_seq.load(Ordering::SeqCst);
            if seq % 2 == 0 {
                let res = self
                    .walk_from(path, &root, cwd, &task_root, follow_last_sym, task)
                    .await;
                if self.move_seq.load(Ordering::SeqCst) == seq {
                    return res;
                }
            }
        }
        let _moves = self.moves.lock().await;
        self.walk_from(path, &root, cwd, &task_root, follow_last_sym, task)
            .await
    }

    async fn walk_from(
        &self,
        path: &Path,
        root: &Arc<dyn Inode>,
        cwd: Option<&Path>,
        task_root: &Arc<dyn Inode>,
        follow_last_sym: bool,
        task: &Arc<Task>,
    ) -> Result<(Vec<Arc<dyn Inode>>, Option<Arc<OpenFile>>)> {
        let (mut chain, magic) = self
            .walk(path, root.clone(), follow_last_sym, Some(task))
            .await?;
        let start = chain[0].clone();
        if let Some(at) = cwd
            && let Ok((mut prefix, _)) = self.walk(at, task_root.clone(), true, Some(task)).await
            && prefix.last().is_some_and(|dir| Arc::ptr_eq(dir, &start))
        {
            prefix.pop();
            prefix.append(&mut chain);
            chain = prefix;
        }
        Ok((chain, magic))
    }

    pub async fn resolve_exec(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<Arc<dyn Inode>> {
        let Some(domain) = landlock::active(task) else {
            return self.resolve_path(path, root, task).await;
        };
        let (chain, _) = self.walk_stable(path, root, true, task).await?;
        landlock::check(&domain, &chain, EXECUTE | READ_FILE).await?;
        Ok(chain.last().unwrap().clone())
    }

    async fn parent_chain(
        &self,
        path: &Path,
        parent: &Arc<dyn Inode>,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<Vec<Arc<dyn Inode>>> {
        let dir = path.parent().unwrap_or(Path::new("."));
        let (chain, _) = self.walk_stable(dir, root, true, task).await?;
        if !Arc::ptr_eq(chain.last().unwrap(), parent) {
            return Err(FsError::PermissionDenied.into());
        }
        Ok(chain)
    }

    /// Serialize a directory move and make it visible to [`Self::walk_stable`].
    async fn begin_move(&self) -> MoveGuard<'_> {
        let lock = self.moves.lock().await;
        self.move_seq.fetch_add(1, Ordering::SeqCst);
        MoveGuard {
            vfs: self,
            _lock: lock,
        }
    }

    /// Returns a clone of the root inode.
    pub fn root_inode(&self) -> Arc<dyn Inode> {
        self.root_inode.lock_save_irq().as_ref().unwrap().clone()
    }

    async fn resolve_parent_dir<'a>(
        &self,
        path: &'a Path,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<(Arc<dyn Inode>, &'a str)> {
        let name = path.file_name().ok_or(FsError::InvalidInput)?;
        let parent = match path.parent() {
            Some(p) => self.resolve_path(p, root, task).await?,
            None => root,
        };
        if parent.getattr().await?.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }
        Ok((parent, name))
    }

    pub(crate) async fn reopen_magic_link(
        src: &OpenFile,
        flags: OpenFlags,
        path: &Path,
    ) -> Result<Option<Arc<OpenFile>>> {
        use ::pipe::{MagicLinkOpenAction as A, MagicLinkTarget as T, decide_magic_link_open};
        let (pipe_info, is_sock, memfd) = {
            let mut g = src.lock().await;
            (
                g.0.as_pipe_end().map(|p| (p.chan.clone(), p.fifo_key)),
                g.0.as_socket().is_some(),
                g.0.as_memfd().map(|m| m.reopen()),
            )
        };
        let inode = src.inode();
        let target = if pipe_info.is_some() {
            T::Pipe
        } else if is_sock {
            T::Socket
        } else if inode.is_some() {
            T::Inode
        } else {
            T::NoInode
        };
        let (fops, is_memfd) = match decide_magic_link_open(
            target,
            flags.contains(OpenFlags::O_PATH),
            flags.contains(OpenFlags::O_NOFOLLOW),
        ) {
            A::RefuseNoFollowEloop => return Err(FsError::Loop.into()),
            A::RejectEnxio => return Err(FsError::NoDeviceOrAddress.into()),
            A::PathOnly => (Box::new(syscalls::mount::OpenTreeFile::empty()) as _, false),
            A::ReopenPipeChan => {
                let (chan, key) = pipe_info.ok_or(FsError::NoDeviceOrAddress)?;
                (pipe::open_pipe_chan(key, Some(chan), flags).await?, false)
            }
            A::ReopenInode => match memfd {
                Some(mf) => (Box::new(mf) as _, true),
                None => return Ok(None),
            },
        };
        let mut of = OpenFile::new(fops, flags);
        match inode {
            Some(i) => of.update(i, path.to_owned()),
            None => of.set_path(path.to_owned()),
        }
        if is_memfd
            && flags.contains(OpenFlags::O_TRUNC)
            && (flags.contains(OpenFlags::O_WRONLY) || flags.contains(OpenFlags::O_RDWR))
        {
            let mut g = of.lock().await;
            let (ops, ctx) = &mut *g;
            ops.truncate(ctx, 0).await?;
        }
        Ok(Some(Arc::new(of)))
    }

    pub async fn open(
        &self,
        path: &Path,
        flags: OpenFlags,
        root: Arc<dyn Inode>,
        mode: FilePermissions,
        task: &Arc<Task>,
    ) -> Result<Arc<OpenFile>> {
        if flags.contains(OpenFlags::O_TMPFILE) {
            return Err(KernelError::OpNotSupported);
        }
        // Keep O_ACCMODE so musl's O_ACCMODE (0o10000003 = O_PATH|3) stays checked by Landlock.
        let flags = if flags.contains(OpenFlags::O_PATH) {
            flags & !(OpenFlags::O_CREAT | OpenFlags::O_EXCL | OpenFlags::O_TRUNC)
        } else {
            flags
        };
        let landlock = landlock::active(task);
        let follow = !flags.contains(OpenFlags::O_NOFOLLOW);
        let resolve_result = match &landlock {
            Some(_) => self.walk_stable(path, root.clone(), follow, task).await,
            None => {
                let start = if path.is_absolute() {
                    task.root.lock_save_irq().0.clone()
                } else {
                    root.clone()
                };
                self.walk(path, start, follow, Some(task)).await
            }
        };

        let (target_inode, magic_file) = match resolve_result {
            Ok((chain, magic)) => {
                if flags.contains(OpenFlags::O_CREAT | OpenFlags::O_EXCL) {
                    return Err(FsError::AlreadyExists.into());
                }
                if let Some(domain) = &landlock {
                    let directory =
                        chain.last().unwrap().getattr().await?.file_type == FileType::Directory;
                    // Linux reports EISDIR before consulting Landlock.
                    if directory && flags.bits() & 3 != 0 {
                        return Err(FsError::IsADirectory.into());
                    }
                    landlock::check(domain, &chain, open_access(flags.bits(), directory)).await?;
                }
                (chain.last().unwrap().clone(), magic)
            }
            Err(KernelError::Fs(FsError::NotFound)) if flags.contains(OpenFlags::O_CREAT) => {
                let (parent_inode, file_name) =
                    self.resolve_parent_dir(path, root.clone(), task).await?;
                if let Some(domain) = &landlock {
                    let chain = self
                        .parent_chain(path, &parent_inode, root.clone(), task)
                        .await?;
                    landlock::check(domain, &chain, MAKE_REG | open_access(flags.bits(), false))
                        .await?;
                }
                let target_inode = parent_inode
                    .create(file_name, FileType::File, mode, Some(date()))
                    .await?;
                notify_create(parent_inode.id(), file_name, false).await;
                (target_inode, None)
            }
            Err(e) => return Err(e),
        };

        let attr = target_inode.getattr().await?;
        if flags.contains(OpenFlags::O_DIRECTORY) && attr.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }
        if attr.file_type == FileType::Directory
            && (flags.contains(OpenFlags::O_WRONLY) || flags.contains(OpenFlags::O_RDWR))
        {
            return Err(FsError::IsADirectory.into());
        }
        if let Some(src) = &magic_file
            && let Some(of) = Self::reopen_magic_link(src, flags, path).await?
        {
            return Ok(of);
        }
        if flags.contains(OpenFlags::O_PATH) {
            let mut of = OpenFile::new(Box::new(syscalls::mount::OpenTreeFile::empty()), flags);
            of.update(target_inode, path.to_owned());
            return Ok(Arc::new(of));
        }
        if flags.contains(OpenFlags::O_TRUNC)
            && attr.file_type == FileType::File
            && (flags.contains(OpenFlags::O_WRONLY) || flags.contains(OpenFlags::O_RDWR))
        {
            target_inode.truncate(0).await?;
            notify_modify(target_inode.id()).await;
        }
        let fops: Box<dyn fops::FileOps> = match attr.file_type {
            FileType::File => Box::new(RegFile::new(target_inode.clone())),
            FileType::Directory => Box::new(DirFile::new(target_inode.clone())),
            FileType::Symlink => return Err(FsError::Loop.into()),
            FileType::BlockDevice(_) => return Err(FsError::NoDevice.into()),
            FileType::CharDevice(d) => {
                let drv = DM
                    .lock_save_irq()
                    .find_char_driver(d.major)
                    .ok_or(FsError::NoDevice)?;
                let mut of = drv
                    .get_device(d.minor)
                    .ok_or(FsError::NoDevice)?
                    .open(flags)?;
                if let Some(f) = Arc::get_mut(&mut of) {
                    f.update(target_inode, path.to_owned());
                }
                return Ok(of);
            }
            FileType::Fifo => {
                pipe::open_pipe_chan(Some(mp_key(target_inode.id())), None, flags).await?
            }
            FileType::Socket => return Err(FsError::NoDeviceOrAddress.into()),
        };
        let mut open_file = OpenFile::new(fops, flags);
        open_file.update(target_inode, path.to_owned());
        Ok(Arc::new(open_file))
    }

    pub async fn mkdir(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        mode: FilePermissions,
        task: &Arc<Task>,
    ) -> Result<()> {
        // Try to resolve the target directory first.
        match self.resolve_path(path, root.clone(), task).await {
            // The path already exists, this is an error.
            Ok(_) => Err(FsError::AlreadyExists.into()),

            // The path does not exist, we need to create it.
            Err(KernelError::Fs(FsError::NotFound)) => {
                let (parent_inode, dir_name) =
                    self.resolve_parent_dir(path, root.clone(), task).await?;
                if landlock::active(task).is_some() {
                    let chain = self.parent_chain(path, &parent_inode, root, task).await?;
                    landlock::check_in(task, &chain, MAKE_DIR).await?;
                }
                parent_inode
                    .create(dir_name, FileType::Directory, mode, Some(date()))
                    .await?;
                notify_create(parent_inode.id(), dir_name, true).await;
                Ok(())
            }

            // Propagate any other errors up the stack.
            Err(e) => Err(e),
        }
    }

    pub async fn unlink(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        remove_dir: bool,
        task: &Arc<Task>,
    ) -> Result<()> {
        // First, resolve the target inode so we can inspect its type.
        let target_inode = self.resolve_path_nofollow(path, root.clone(), task).await?;

        let attr = target_inode.getattr().await?;

        // Validate flag and file-type combinations.
        match attr.file_type {
            FileType::Directory if !remove_dir => {
                return Err(FsError::IsADirectory.into());
            }
            FileType::Directory => { /* OK: rmdir semantics */ }
            _ if remove_dir => {
                return Err(FsError::NotADirectory.into());
            }
            _ => { /* Regular unlink */ }
        }

        let (parent_inode, name) = self.resolve_parent_dir(path, root.clone(), task).await?;
        let parent_attr = parent_inode.getattr().await?;
        {
            let creds = task.creds.lock_save_irq();
            if attr.permissions.contains(FilePermissions::S_ISVTX)
                && attr.uid != creds.euid()
                && parent_attr.uid != creds.euid()
            {
                creds.caps().check_capable(CapabilitiesFlags::CAP_FOWNER)?;
            }
        }
        if landlock::active(task).is_some() {
            let chain = self.parent_chain(path, &parent_inode, root, task).await?;
            let request = if remove_dir { REMOVE_DIR } else { REMOVE_FILE };
            landlock::check_in(task, &chain, request).await?;
        }
        parent_inode.unlink(name).await?;
        let is_dir = attr.file_type == FileType::Directory;
        if attr.nlinks <= 1 {
            xattr_fallback::clear_inode(target_inode.id());
        }
        notify_delete(parent_inode.id(), name, is_dir).await;
        notify_delete_self(target_inode.id(), is_dir).await;

        Ok(())
    }

    pub async fn link(
        &self,
        target: Arc<dyn Inode>,
        new_parent: Arc<dyn Inode>,
        name: &str,
    ) -> Result<()> {
        // just delegate to inode only, all handling is done at the syscall level
        new_parent.link(name, target).await?;
        notify_create(new_parent.id(), name, false).await;
        Ok(())
    }

    pub async fn symlink(
        &self,
        target: &Path,
        link: &Path,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<()> {
        match self.resolve_path_nofollow(link, root.clone(), task).await {
            Ok(_) => Err(FsError::AlreadyExists.into()),
            Err(KernelError::Fs(FsError::NotFound)) => {
                let (parent_inode, name) =
                    self.resolve_parent_dir(link, root.clone(), task).await?;
                if landlock::active(task).is_some() {
                    let chain = self.parent_chain(link, &parent_inode, root, task).await?;
                    landlock::check_in(task, &chain, MAKE_SYM).await?;
                }
                parent_inode.symlink(name, target).await?;
                notify_create(parent_inode.id(), name, false).await;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    pub async fn rename(
        &self,
        old_parent_inode: Arc<dyn Inode>,
        old_name: &str,
        new_parent_inode: Arc<dyn Inode>,
        new_name: &str,
        no_replace: bool,
    ) -> Result<()> {
        let target_inode = old_parent_inode.lookup(old_name).await?;
        let target_attr = target_inode.getattr().await?;

        {
            let _move = self.begin_move().await;
            new_parent_inode
                .rename_from(old_parent_inode.clone(), old_name, new_name, no_replace)
                .await?;
        }

        notify_move(
            old_parent_inode.id(),
            old_name,
            new_parent_inode.id(),
            new_name,
            target_inode.id(),
            target_attr.file_type == FileType::Directory,
        )
        .await;

        Ok(())
    }

    pub async fn exchange(
        &self,
        old_parent_inode: Arc<dyn Inode>,
        old_name: &str,
        new_parent_inode: Arc<dyn Inode>,
        new_name: &str,
    ) -> Result<()> {
        let _move = self.begin_move().await;
        old_parent_inode
            .exchange(old_name, new_parent_inode, new_name)
            .await
    }

    pub fn is_mount_root(&self, id: InodeId) -> bool {
        self.state
            .lock_save_irq()
            .mounts
            .values()
            .any(|mount| mount.root_inode.id() == id)
    }
}

pub static VFS: VFS = VFS::new();

impl VFS {
    /// Flushes all mounted filesystems and their underlying block devices.
    /// Any individual error is logged and ignored so that a single faulty
    /// filesystem does not block the shutdown sequence.
    pub async fn sync_all(&self) -> Result<()> {
        let filesystems: Vec<_> = {
            let state = self.state.lock_save_irq();
            state.filesystems.values().cloned().collect()
        };

        for fs in filesystems {
            // Ignore per-filesystem errors; best-effort
            let _ = fs.sync().await;
        }

        Ok(())
    }

    /// Syncs the filesystem that contains the given inode.
    pub async fn sync(&self, inode: Arc<dyn Inode>) -> Result<()> {
        let fs = self
            .state
            .lock_save_irq()
            .get_fs(inode.id())
            .ok_or(FsError::NoDevice)?;
        fs.sync().await
    }
}

#[cfg(test)]
mod tests {
    use crate::fs::VFS;
    use elysia_macros::ktest;

    #[ktest]
    async fn test_sync_all() {
        VFS.sync_all().await.unwrap();
    }
}
