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
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
    fs::{
        BlockDevice, FS_ID_START, FileType, Filesystem, Inode, InodeId, OpenFlags,
        attr::{FileAttr, FilePermissions},
        path::Path,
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

/// Per-task private mount namespace backed by [`mount::MountMap`].
pub type MountNamespace = mount::MountMap<Arc<dyn Inode>>;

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

struct VfsState {
    /// Hierarchy of global mounts keyed by `(parent_mount_id, mountpoint_inode_key)`.
    mounts: mount::MountMap<Mount>,
    filesystems: BTreeMap<u64, Arc<dyn Filesystem>>,
    noexec_fs_ids: BTreeSet<u64>,
    mount_table: MountTable,
}

fn mp_key(id: InodeId) -> (u64, u64) {
    (id.fs_id(), id.inode_id())
}

fn project_mount_map<V>(map: &mount::MountMap<V>, base: &[MountRecord]) -> Vec<MountRecord> {
    let by_mp: BTreeMap<(u64, u64), &MountRecord> =
        base.iter().map(|r| (r.mount_point_key, r)).collect();
    map.project_records(
        |n, m| MountRecord {
            mount_id: n.id,
            parent_id: n.parent_id,
            fs_id: m.fs_id,
            mount_point_key: n.mp_key,
            mount_point: m.mount_point.clone(),
            source: m.source.clone(),
            fstype: m.fstype.clone(),
            read_only: m.read_only,
            noexec: m.noexec,
        },
        |n| {
            by_mp.get(&n.mp_key).map(|r| {
                let mut c = (*r).clone();
                c.mount_id = n.id;
                c.parent_id = n.parent_id;
                c
            })
        },
    )
}

impl VfsState {
    /// Creates a new, empty VfsState.
    const fn new() -> Self {
        Self {
            mounts: mount::MountMap::new(),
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

    fn set_root_mount(&mut self, root_id: InodeId, mount: Mount) {
        let (fs_id, magic) = (mount.fs.id(), mount.fs.magic());
        self.filesystems.insert(fs_id, mount.fs.clone());
        self.record_mount(root_id, fs_id, magic, None, Some("/"));
        let fstype = self
            .mount_table
            .snapshot(|_, _| true)
            .into_iter()
            .find(|r| r.mount_point_key == mp_key(root_id))
            .map(|r| r.fstype)
            .filter(|s| !s.is_empty() && s != "none" && s != "unknown")
            .unwrap_or_else(|| alloc::string::String::from("root"));
        if let Ok(id) = self.mounts.set_root(mp_key(root_id), mount) {
            self.mounts.set_meta(
                id,
                mount::MountMetaEntry::new_fs("/", &fstype, &fstype, fs_id, false, false),
            );
        }
    }

    fn add_mount(
        &mut self,
        parent_mnt: u64,
        mp_id: InodeId,
        mount: Mount,
        fstype: Option<&str>,
        mount_path: Option<&str>,
    ) -> Option<u64> {
        let (fs_id, magic) = (mount.fs.id(), mount.fs.magic());
        let root_key = mp_key(mount.root_inode.id());
        self.filesystems.insert(fs_id, mount.fs.clone());
        let meta = mount::MountMetaEntry::from_fs_driver(
            mount_path,
            fstype,
            fs_id,
            self.noexec_fs_ids.contains(&fs_id),
        );
        let id = self
            .mounts
            .attach_with_meta(parent_mnt, mp_key(mp_id), root_key, mount, false, meta)
            .ok()
            .map(|(id, _)| id);
        if !self.mount_table.contains(&mp_key(mp_id)) {
            self.record_mount(mp_id, fs_id, magic, fstype, mount_path);
        }
        id
    }

    fn remove_mount_by_target(&mut self, target_id: InodeId) -> Option<()> {
        let dropped = self.mounts.remove_by_mp_or_root(mp_key(target_id));
        if dropped.is_empty() {
            return None;
        }
        self.mount_table.remove(&mp_key(target_id));
        for m in dropped {
            let fs_id = m.fs.id();
            if !m.is_bind && !self.mounts.values().any(|x| x.fs.id() == fs_id) {
                self.filesystems.remove(&fs_id);
            }
        }
        Some(())
    }

    fn get_mount_root(&self, parent_mnt: u64, inode_id: &InodeId) -> Option<(u64, Arc<dyn Inode>)> {
        let (cid, m) = self.mounts.child(parent_mnt, mp_key(*inode_id))?;
        Some((cid, m.root_inode.clone()))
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
        let mut st = self.state.lock_save_irq();
        st.set_root_mount(
            root_inode.id(),
            Mount {
                fs,
                root_inode: root_inode.clone(),
                is_bind: false,
            },
        );
        drop(st);
        crate::drivers::fs::proc::notify_mountinfo_changed();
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
            .map_values(|m| m.root_inode.clone())
    }

    /// Updates the display path and source recorded for `mount_point_id`.
    #[cfg(target_arch = "x86_64")]
    pub fn set_mount_label(&self, mount_point_id: InodeId, mount_point: &str, source: &str) {
        let mut st = self.state.lock_save_irq();
        st.mount_table
            .set_label(&mp_key(mount_point_id), mount_point, source);
        st.mounts
            .set_label_for_mp(mp_key(mount_point_id), mount_point, source);
        drop(st);
        crate::drivers::fs::proc::notify_mountinfo_changed();
    }

    /// Snapshots mount records visible to `task` (respecting private `CLONE_NEWNS`
    /// and projecting real `parent_id` values from `MountMap` for global mounts).
    pub fn snapshot_mount_records(&self, task: Option<&Task>) -> Vec<MountRecord> {
        let ns_opt = task.and_then(|t| t.mount_ns.lock_save_irq().as_ref().cloned());
        let (base, global_proj) = {
            let st = self.state.lock_save_irq();
            let base = st.mount_table.snapshot(|_, _| true);
            let global_proj = if ns_opt.is_none() {
                Some(project_mount_map(&st.mounts, &base))
            } else {
                None
            };
            (base, global_proj)
        };
        let out = match (ns_opt, global_proj) {
            (Some(ns), _) => project_mount_map(&ns.lock_save_irq(), &base),
            (None, Some(proj)) => proj,
            (None, None) => Vec::new(),
        };
        if out.is_empty() { base } else { out }
    }

    fn lookup_mount_root(
        &self,
        parent_mnt: u64,
        inode_id: &InodeId,
        task: Option<&Arc<Task>>,
    ) -> Option<(u64, Arc<dyn Inode>)> {
        if let Some(task) = task
            && let Some(ns) = task.mount_ns.lock_save_irq().as_ref().cloned()
        {
            return ns
                .lock_save_irq()
                .child(parent_mnt, mp_key(*inode_id))
                .map(|(cid, n)| (cid, n.clone()));
        }
        self.state
            .lock_save_irq()
            .get_mount_root(parent_mnt, inode_id)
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
        let parent_mnt = st
            .mounts
            .mount_id_for_fs(mp_id.fs_id())
            .unwrap_or(mount::ROOT_MOUNT_ID);
        st.add_mount(
            parent_mnt,
            mp_id,
            Mount {
                fs,
                root_inode,
                is_bind: false,
            },
            Some(driver_name),
            None,
        );
        st.record_mount(mp_id, fs_id, magic, Some(driver_name), None);
        drop(st);
        crate::drivers::fs::proc::notify_mountinfo_changed();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn attach_fs_at(
        &self,
        parent_mnt: u64,
        mount_point: Arc<dyn Inode>,
        fs: Arc<dyn Filesystem>,
        driver_name: Option<&str>,
        mount_path: Option<&str>,
        noexec: bool,
        task: &Arc<Task>,
    ) -> Result<u64> {
        if mount_point.getattr().await?.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }
        let (fs_id, magic, mp_id) = (fs.id(), fs.magic(), mount_point.id());
        let root_inode = fs.root_inode().await?;
        let root_key = mp_key(root_inode.id());
        let ns_opt = task.mount_ns.lock_save_irq().as_ref().cloned();
        let mut st = self.state.lock_save_irq();
        if noexec {
            st.noexec_fs_ids.insert(fs_id);
        }
        let child_mnt = if let Some(ns) = ns_opt {
            st.filesystems.insert(fs_id, fs);
            drop(st);
            let meta = mount_path.map(|mp| {
                let ft = driver_name.unwrap_or("none");
                mount::MountMetaEntry::new_fs(mp, ft, ft, fs_id, false, noexec)
            });
            let (id, _) = ns
                .lock_save_irq()
                .attach_with_meta(parent_mnt, mp_key(mp_id), root_key, root_inode, false, meta)
                .map_err(|_| KernelError::NoSpace)?;
            id
        } else {
            st.record_mount(mp_id, fs_id, magic, driver_name, mount_path);
            let id = st
                .add_mount(
                    parent_mnt,
                    mp_id,
                    Mount {
                        fs,
                        root_inode,
                        is_bind: false,
                    },
                    driver_name,
                    mount_path,
                )
                .ok_or(KernelError::NoSpace)?;
            drop(st);
            id
        };
        crate::drivers::fs::proc::notify_mountinfo_changed();
        Ok(child_mnt)
    }

    /// Returns `true` if `fs_id` was mounted with `MS_NOEXEC`.
    #[inline]
    pub fn is_noexec_fs(&self, fs_id: u64) -> bool {
        self.state.lock_save_irq().noexec_fs_ids.contains(&fs_id)
    }

    /// Sets or clears per-mount `MS_NOSUID` on `mnt_id` inside `task`'s mount namespace.
    pub(crate) fn set_mount_nosuid(&self, mnt_id: u64, nosuid: bool, task: &Arc<Task>) {
        match Self::task_mount_ns(task) {
            Some(ns) => {
                ns.lock_save_irq().set_nosuid(mnt_id, nosuid);
            }
            None => {
                self.state.lock_save_irq().mounts.set_nosuid(mnt_id, nosuid);
            }
        }
    }

    /// Returns `true` if `mnt_id` has `MS_NOSUID` set inside `task`'s mount namespace.
    pub(crate) fn is_mount_nosuid(&self, mnt_id: u64, task: &Task) -> bool {
        match Self::task_mount_ns(task) {
            Some(ns) => ns.lock_save_irq().is_nosuid(mnt_id),
            None => self.state.lock_save_irq().mounts.is_nosuid(mnt_id),
        }
    }

    /// Records `(MountFlags, locked_mask)` security state inside `task`'s mount namespace.
    pub(crate) fn record_mount_security(
        &self,
        key: (u64, u64),
        flags: mount::MountFlags,
        in_user_ns: bool,
        task: &Task,
    ) -> core::result::Result<(), mount::MountError> {
        match Self::task_mount_ns(task) {
            Some(ns) => ns.lock_save_irq().record_security(key, flags, in_user_ns),
            None => self
                .state
                .lock_save_irq()
                .mounts
                .record_security(key, flags, in_user_ns),
        }
    }

    /// Validates and updates remount security state strictly inside `task`'s mount namespace.
    pub(crate) fn remount_security(
        &self,
        key: (u64, u64),
        requested: mount::MountFlags,
        has_cap_sys_admin: bool,
        in_user_ns: bool,
        task: &Task,
    ) -> core::result::Result<mount::MountFlags, mount::MountError> {
        match Self::task_mount_ns(task) {
            Some(ns) => {
                ns.lock_save_irq()
                    .remount_security(key, requested, has_cap_sys_admin, in_user_ns)
            }
            None => self.state.lock_save_irq().mounts.remount_security(
                key,
                requested,
                has_cap_sys_admin,
                in_user_ns,
            ),
        }
    }

    /// Returns stored `(MountFlags, locked_mask)` inside `task`'s mount namespace.
    pub(crate) fn get_mount_security(
        &self,
        key: (u64, u64),
        task: &Task,
    ) -> Option<(mount::MountFlags, u64)> {
        match Self::task_mount_ns(task) {
            Some(ns) => ns.lock_save_irq().get_security(key),
            None => self.state.lock_save_irq().mounts.get_security(key),
        }
    }

    /// Removes stored mount security state inside `task`'s mount namespace.
    pub(crate) fn remove_mount_security(&self, key: (u64, u64), task: &Task) {
        match Self::task_mount_ns(task) {
            Some(ns) => ns.lock_save_irq().remove_security(key),
            None => self.state.lock_save_irq().mounts.remove_security(key),
        }
    }

    fn task_mount_ns(task: &Task) -> Option<Arc<SpinLock<MountNamespace>>> {
        task.mount_ns.lock_save_irq().as_ref().cloned()
    }

    /// Creates a bind mount (`MS_BIND`) from `target_inode` onto `(parent_mnt, mount_point)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn bind_mount(
        &self,
        parent_mnt: u64,
        mount_point: Arc<dyn Inode>,
        src_mnt: u64,
        target_inode: Arc<dyn Inode>,
        recursive: bool,
        src_path: Option<&str>,
        mount_path: Option<&str>,
        task: &Arc<Task>,
    ) -> Result<u64> {
        let (mp_k, dst_k) = (mp_key(mount_point.id()), mp_key(target_inode.id()));
        let dm = mount_path.map(|mp| mount::MountMetaEntry::new_bind(mp, dst_k.0));
        if let Some(ns) = Self::task_mount_ns(task) {
            let (id, _) = ns
                .lock_save_irq()
                .bind_from_with_paths(
                    src_mnt,
                    parent_mnt,
                    mp_k,
                    dst_k,
                    target_inode,
                    recursive,
                    dm,
                    src_path,
                    mount_path,
                    Arc::clone,
                )
                .map_err(|_| KernelError::NoSpace)?;
            crate::drivers::fs::proc::notify_mountinfo_changed();
            return Ok(id);
        }
        let fs = self.get_fs(target_inode.clone()).await?;
        let m = Mount {
            fs,
            root_inode: target_inode,
            is_bind: true,
        };
        let (id, _) = self
            .state
            .lock_save_irq()
            .mounts
            .bind_from_with_paths(
                src_mnt,
                parent_mnt,
                mp_k,
                dst_k,
                m,
                recursive,
                dm,
                src_path,
                mount_path,
                |x| Mount {
                    fs: x.fs.clone(),
                    root_inode: x.root_inode.clone(),
                    is_bind: true,
                },
            )
            .map_err(|_| KernelError::NoSpace)?;
        crate::drivers::fs::proc::notify_mountinfo_changed();
        Ok(id)
    }

    /// Lists mount IDs visible in `task`'s mount namespace (`listmount(2)`).
    pub(crate) fn list_mounts(
        &self,
        req: &mount::MntIdReq,
        flags: u32,
        nr_mnt_ids: usize,
        task: &Arc<Task>,
    ) -> Result<Option<Vec<u64>>> {
        let map = |e| match e {
            mount::MountError::InvalidValue => KernelError::InvalidValue,
            _ => KernelError::NoSpace,
        };
        match Self::task_mount_ns(task) {
            Some(ns) => ns
                .lock_save_irq()
                .list_mounts(req, flags, nr_mnt_ids)
                .map_err(map),
            None => self
                .state
                .lock_save_irq()
                .mounts
                .list_mounts(req, flags, nr_mnt_ids)
                .map_err(map),
        }
    }

    /// Updates the `read_only` flag recorded for `mnt_id` in `task`'s view.
    pub(crate) fn set_mount_read_only(&self, mnt_id: u64, read_only: bool, task: &Arc<Task>) {
        match Self::task_mount_ns(task) {
            Some(ns) => {
                ns.lock_save_irq().set_read_only(mnt_id, read_only);
            }
            None => {
                self.state
                    .lock_save_irq()
                    .mounts
                    .set_read_only(mnt_id, read_only);
            }
        }
        crate::drivers::fs::proc::notify_mountinfo_changed();
    }

    /// Returns `true` if `mnt_id` is marked read-only in `task`'s mount view.
    pub(crate) fn is_mount_read_only(&self, mnt_id: u64, task: &Arc<Task>) -> bool {
        match Self::task_mount_ns(task) {
            Some(ns) => ns.lock_save_irq().is_read_only(mnt_id),
            None => self.state.lock_save_irq().mounts.is_read_only(mnt_id),
        }
    }

    /// Rejects mutations on a read-only mount with `EROFS`, even for root or `CAP_DAC_OVERRIDE`.
    pub(crate) fn check_mount_writable(&self, mnt_id: u64, task: &Arc<Task>) -> Result<()> {
        mount::check_mount_writable(self.is_mount_read_only(mnt_id, task))
            .map_err(|_| KernelError::from(FsError::ReadOnlyFilesystem))
    }

    /// Enforces POSIX `W_OK | X_OK` DAC checks on `dir_attr` for `task`.
    pub(crate) fn check_dir_write_dac(&self, dir_attr: &FileAttr, task: &Arc<Task>) -> Result<()> {
        let (euid, egid, groups, has_dac_override) = {
            let creds = task.creds.lock_save_irq();
            let groups: Vec<u32> = creds.sup_groups().iter().copied().map(u32::from).collect();
            (
                u32::from(creds.euid()),
                u32::from(creds.egid()),
                groups,
                creds.caps().is_capable(CapabilitiesFlags::CAP_DAC_OVERRIDE),
            )
        };
        mount::check_dir_write_dac(
            u32::from(dir_attr.permissions.bits()),
            u32::from(dir_attr.uid),
            u32::from(dir_attr.gid),
            euid,
            egid,
            &groups,
            has_dac_override,
        )
        .map_err(|_| KernelError::from(FsError::PermissionDenied))
    }

    /// Atomically moves `src_mnt` onto `(parent_mnt, mount_point)`.
    pub async fn move_mount(
        &self,
        src_mnt: u64,
        parent_mnt: u64,
        mount_point: Arc<dyn Inode>,
        mount_path: Option<&str>,
        task: &Arc<Task>,
    ) -> Result<()> {
        let k = mp_key(mount_point.id());
        let map_mv = |e| match e {
            mount::MountError::BindCycle | mount::MountError::InvalidValue => {
                KernelError::InvalidValue
            }
            _ => KernelError::NoSpace,
        };
        let r = match Self::task_mount_ns(task) {
            Some(ns) => ns
                .lock_save_irq()
                .move_mount_to(src_mnt, parent_mnt, k, mount_path)
                .map(|_| ()),
            None => self
                .state
                .lock_save_irq()
                .mounts
                .move_mount_to(src_mnt, parent_mnt, k, mount_path)
                .map(|_| ()),
        };
        r.map_err(map_mv)?;
        crate::drivers::fs::proc::notify_mountinfo_changed();
        Ok(())
    }

    /// Promotes `src_mnt` to `ROOT_MOUNT_ID` inside a task's private mount namespace.
    pub(crate) fn pivot_to_root(&self, src_mnt: u64, task: &Arc<Task>) -> Result<()> {
        let ns = Self::task_mount_ns(task).ok_or(KernelError::InvalidValue)?;
        ns.lock_save_irq()
            .pivot_to_root(src_mnt)
            .map_err(|_| KernelError::InvalidValue)?;
        crate::drivers::fs::proc::notify_mountinfo_changed();
        Ok(())
    }

    /// Executes `pivot_root(2)` inside a task's private mount namespace,
    /// optionally re-attaching the previous root at `put_old`.
    pub(crate) fn pivot_root_ns(
        &self,
        new_root_mnt: u64,
        put_old: Option<(u64, (u64, u64), &str)>,
        task: &Arc<Task>,
    ) -> Result<()> {
        let ns = Self::task_mount_ns(task).ok_or(KernelError::InvalidValue)?;
        ns.lock_save_irq()
            .pivot_root_with_old(new_root_mnt, put_old)
            .map_err(|_| KernelError::InvalidValue)?;
        crate::drivers::fs::proc::notify_mountinfo_changed();
        Ok(())
    }

    /// Unmounts a filesystem or bind mount, skipping blocking `sync()` when
    /// `skip_sync` is set (`MNT_DETACH` or `MNT_FORCE`).
    ///
    /// Returns `Ok(true)` when a mount entry was removed and `Ok(false)` when
    /// only a stacked self-pivot old-root overlay was popped from `ROOT_MOUNT_ID`.
    pub async fn unmount_with_opts(
        &self,
        target_inode: Arc<dyn Inode>,
        skip_sync: bool,
        task: &Arc<Task>,
    ) -> Result<bool> {
        if !skip_sync {
            let _ = self.sync(target_inode.clone()).await;
        }
        let key = mp_key(target_inode.id());
        if let Some(ns) = task.mount_ns.lock_save_irq().as_ref().cloned() {
            let mut guard = ns.lock_save_irq();
            if guard.pop_self_pivot_old_root(key) {
                drop(guard);
                crate::drivers::fs::proc::notify_mountinfo_changed();
                return Ok(false);
            }
            let removed = guard.remove_by_mp_or_root(key);
            drop(guard);
            if removed.is_empty() {
                return Err(KernelError::InvalidValue);
            }
            crate::drivers::fs::proc::notify_mountinfo_changed();
            return Ok(true);
        }
        self.state
            .lock_save_irq()
            .remove_mount_by_target(target_inode.id())
            .ok_or(KernelError::InvalidValue)?;
        crate::drivers::fs::proc::notify_mountinfo_changed();
        Ok(true)
    }

    pub async fn get_fs(&self, inode: Arc<dyn Inode>) -> Result<Arc<dyn Filesystem>> {
        self.state
            .lock_save_irq()
            .get_fs(inode.id())
            .ok_or(KernelError::from(FsError::NoDevice))
    }

    /// Resolves `path` from `root` starting at `start_mnt` (or task root when absolute).
    pub async fn resolve_path_from_mnt(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        start_mnt: u64,
        task: &Arc<Task>,
    ) -> Result<Arc<dyn Inode>> {
        let (r, mnt) = if path.is_absolute() {
            (Self::path_base(path, task), mount::ROOT_MOUNT_ID)
        } else {
            (root, start_mnt)
        };
        self.resolve_path_internal(path, r, true, mnt, Some(task))
            .await
    }

    pub async fn resolve_path_nofollow_from_mnt(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        start_mnt: u64,
        task: &Arc<Task>,
    ) -> Result<Arc<dyn Inode>> {
        let (r, mnt) = if path.is_absolute() {
            (Self::path_base(path, task), mount::ROOT_MOUNT_ID)
        } else {
            (root, start_mnt)
        };
        self.resolve_path_internal(path, r, false, mnt, Some(task))
            .await
    }

    /// Resolves the mount ID corresponding to an absolute directory path `base_abs`.
    pub(crate) async fn resolve_start_mnt(&self, base_abs: Option<&str>, task: &Arc<Task>) -> u64 {
        if let Some(abs) = base_abs
            && abs.starts_with('/')
            && let Ok((_, mid)) = self.resolve_with_mnt(Path::new(abs), task, true).await
        {
            mid
        } else {
            mount::ROOT_MOUNT_ID
        }
    }

    /// Resolves `path` from `root` (or task root when absolute).
    pub async fn resolve_path(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<Arc<dyn Inode>> {
        self.resolve_path_from_mnt(path, root, mount::ROOT_MOUNT_ID, task)
            .await
    }

    pub async fn resolve_path_nofollow(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<Arc<dyn Inode>> {
        self.resolve_path_nofollow_from_mnt(path, root, mount::ROOT_MOUNT_ID, task)
            .await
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
        self.resolve_path_internal(path, r, true, mount::ROOT_MOUNT_ID, None)
            .await
    }

    async fn resolve_path_internal(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        follow_last_sym: bool,
        start_mnt: u64,
        task: Option<&Arc<Task>>,
    ) -> Result<Arc<dyn Inode>> {
        let (mut chain, _) = self
            .walk(path, root, follow_last_sym, start_mnt, task)
            .await?;
        Ok(chain.pop().unwrap())
    }

    pub(crate) async fn resolve_path_with_mnt_from(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        follow_last_sym: bool,
        start_mnt: u64,
        task: &Arc<Task>,
    ) -> Result<(Arc<dyn Inode>, u64)> {
        let (r, mnt) = if path.is_absolute() {
            (Self::path_base(path, task), mount::ROOT_MOUNT_ID)
        } else {
            (root, start_mnt)
        };
        let (mut chain, _, mnt_id) = self
            .walk_raw(path, r, follow_last_sym, true, mnt, Some(task))
            .await?;
        Ok((chain.pop().unwrap(), mnt_id))
    }

    pub(crate) async fn resolve_with_mnt(
        &self,
        path: &Path,
        task: &Arc<Task>,
        enter_final: bool,
    ) -> Result<(Arc<dyn Inode>, u64)> {
        let r = task.fs.root_inode();
        let (mut chain, _, mnt_id) = self
            .walk_raw(path, r, true, enter_final, mount::ROOT_MOUNT_ID, Some(task))
            .await?;
        Ok((chain.pop().unwrap(), mnt_id))
    }

    pub(crate) fn mount_info_for_inode(
        &self,
        id: InodeId,
        task: Option<&Arc<Task>>,
    ) -> (u64, bool) {
        let key = mp_key(id);
        if let Some(t) = task
            && let Some(ns) = Self::task_mount_ns(t)
            && let Some(info) = ns.lock_save_irq().mount_info_for_root(key)
        {
            return info;
        }
        self.state
            .lock_save_irq()
            .mounts
            .mount_info_for_root(key)
            .unwrap_or((id.fs_id(), false))
    }

    pub(crate) fn is_mount_root_in(
        &self,
        id: InodeId,
        mnt_id: u64,
        task: Option<&Arc<Task>>,
    ) -> bool {
        let key = mp_key(id);
        match task.and_then(|t| Self::task_mount_ns(t)) {
            Some(ns) => ns.lock_save_irq().is_mount_root_in(key, mnt_id),
            None => self
                .state
                .lock_save_irq()
                .mounts
                .is_mount_root_in(key, mnt_id),
        }
    }

    pub(crate) fn pop_mount_for_dotdot(
        &self,
        cur: &mut Arc<dyn Inode>,
        mnt: &mut u64,
        stack: &mut Vec<(u64, Arc<dyn Inode>)>,
        task: Option<&Arc<Task>>,
    ) -> bool {
        let mut popped = false;
        while let Some(&(pm, _)) = stack.last() {
            let at_root = *mnt == mount::ROOT_MOUNT_ID
                && task.is_some_and(|t| Arc::ptr_eq(cur, &t.fs.root_inode()));
            if !self.is_mount_root_in(cur.id(), *mnt, task) || at_root {
                break;
            }
            if let Some((_, mp)) = stack.pop() {
                (*mnt, *cur, popped) = (pm, mp, true);
            }
        }
        popped
    }

    pub(crate) fn enter_mount(
        &self,
        cur: Arc<dyn Inode>,
        cur_mnt: &mut u64,
        chain: &mut Vec<Arc<dyn Inode>>,
        task: Option<&Arc<Task>>,
    ) -> Arc<dyn Inode> {
        if let Some((cid, mr)) = self.lookup_mount_root(*cur_mnt, &cur.id(), task) {
            *cur_mnt = cid;
            if !Arc::ptr_eq(&mr, &cur) {
                chain.push(cur);
            }
            return mr;
        }
        cur
    }

    async fn walk(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        follow_last_sym: bool,
        start_mnt: u64,
        task: Option<&Arc<Task>>,
    ) -> Result<(Vec<Arc<dyn Inode>>, Option<Arc<OpenFile>>)> {
        let (chain, magic, _) = self
            .walk_raw(path, root, follow_last_sym, true, start_mnt, task)
            .await?;
        Ok((chain, magic))
    }

    async fn walk_raw(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        follow_last_sym: bool,
        enter_final: bool,
        start_mnt: u64,
        task: Option<&Arc<Task>>,
    ) -> Result<(Vec<Arc<dyn Inode>>, Option<Arc<OpenFile>>, u64)> {
        let mut chain = Vec::new();
        let mut mount_stack: Vec<(u64, Arc<dyn Inode>)> = Vec::new();
        let (mut current_inode, mut cur_ft) = (root, None::<FileType>);
        let (mut cur_mnt, mut symlink_count) = (start_mnt, 0);
        let mut components = elysia_lib::fs::path::PathWalkStack::new(path);

        while let Some(comp) = components.pop_next() {
            let (prev_mnt, prev_id, prev_inode) =
                (cur_mnt, current_inode.id(), current_inode.clone());
            current_inode = self.enter_mount(current_inode, &mut cur_mnt, &mut chain, task);
            if cur_mnt != prev_mnt {
                mount_stack.push((prev_mnt, prev_inode));
            }
            cur_ft = cur_ft.filter(|_| cur_mnt == prev_mnt && current_inode.id() == prev_id);
            if cur_ft.is_none() {
                cur_ft = Some(current_inode.getattr().await?.file_type);
            }
            if cur_ft != Some(FileType::Directory) {
                return Err(FsError::NotADirectory.into());
            }
            let component = comp.as_str();
            if component == "." {
                components.restore_remainder(comp);
                continue;
            }
            let is_dotdot = component == "..";
            if is_dotdot
                && self.pop_mount_for_dotdot(
                    &mut current_inode,
                    &mut cur_mnt,
                    &mut mount_stack,
                    task,
                )
            {
                cur_ft = None;
            }
            let next_inode = current_inode.lookup(component).await?;
            components.restore_remainder(comp);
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
                    let trailing = path.as_str().ends_with('/');
                    if let Some(target) = file.inode() {
                        if trailing && target.getattr().await?.file_type != FileType::Directory {
                            return Err(FsError::NotADirectory.into());
                        }
                        return Ok((alloc::vec![target], Some(file), cur_mnt));
                    }
                    if trailing {
                        return Err(FsError::NotADirectory.into());
                    }
                    return Ok((alloc::vec![next_inode], Some(file), cur_mnt));
                }
                if let Some(target) = next_inode.follow_link().await? {
                    chain.clear();
                    mount_stack.clear();
                    (current_inode, cur_ft) = (target, None);
                    continue;
                }
                let target = next_inode.readlink().await?;
                let is_abs = target.is_absolute();
                components.push_symlink(target);
                if is_abs {
                    chain.clear();
                    mount_stack.clear();
                    cur_mnt = mount::ROOT_MOUNT_ID;
                    current_inode = task
                        .map(|t| t.fs.root_inode())
                        .unwrap_or_else(|| self.root_inode());
                    cur_ft = None;
                }
                continue;
            }
            if is_dotdot {
                chain.clear();
            } else {
                chain.push(current_inode);
            }
            (current_inode, cur_ft) = (next_inode, Some(attr.file_type));
        }
        if enter_final {
            let (prev_mnt, prev_id) = (cur_mnt, current_inode.id());
            current_inode = self.enter_mount(current_inode, &mut cur_mnt, &mut chain, task);
            cur_ft = cur_ft.filter(|_| cur_mnt == prev_mnt && current_inode.id() == prev_id);
        }
        let trailing = path.as_str().ends_with('/');
        if trailing && cur_ft.is_none() {
            cur_ft = Some(current_inode.getattr().await?.file_type);
        }
        if trailing && cur_ft != Some(FileType::Directory) {
            return Err(FsError::NotADirectory.into());
        }
        chain.push(current_inode);
        Ok((chain, None, cur_mnt))
    }

    pub(crate) async fn walk_stable(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        start_mnt: u64,
        follow_last_sym: bool,
        task: &Arc<Task>,
    ) -> Result<(Vec<Arc<dyn Inode>>, Option<Arc<OpenFile>>, u64)> {
        let task_root = task.fs.root_inode();
        let (root, cwd, start_mnt) = if path.is_absolute() {
            (task_root.clone(), None, mount::ROOT_MOUNT_ID)
        } else {
            let (inode, at) = task.fs.cwd();
            let cwd = Arc::ptr_eq(&inode, &root).then_some(at);
            (root, cwd, start_mnt)
        };
        let cwd = cwd.as_deref();
        for _ in 0..4 {
            let seq = self.move_seq.load(Ordering::SeqCst);
            if seq % 2 == 0 {
                let res = self
                    .walk_from(
                        path,
                        &root,
                        start_mnt,
                        cwd,
                        &task_root,
                        follow_last_sym,
                        task,
                    )
                    .await;
                if self.move_seq.load(Ordering::SeqCst) == seq {
                    return res;
                }
            }
        }
        let _moves = self.moves.lock().await;
        self.walk_from(
            path,
            &root,
            start_mnt,
            cwd,
            &task_root,
            follow_last_sym,
            task,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn walk_from(
        &self,
        path: &Path,
        root: &Arc<dyn Inode>,
        start_mnt: u64,
        cwd: Option<&Path>,
        task_root: &Arc<dyn Inode>,
        follow_last_sym: bool,
        task: &Arc<Task>,
    ) -> Result<(Vec<Arc<dyn Inode>>, Option<Arc<OpenFile>>, u64)> {
        let (mut chain, magic, mnt_id) = self
            .walk_raw(
                path,
                root.clone(),
                follow_last_sym,
                true,
                start_mnt,
                Some(task),
            )
            .await?;
        let start = chain[0].clone();
        if let Some(at) = cwd
            && let Ok((mut prefix, _)) = self
                .walk(
                    at,
                    task_root.clone(),
                    true,
                    mount::ROOT_MOUNT_ID,
                    Some(task),
                )
                .await
            && prefix.last().is_some_and(|dir| Arc::ptr_eq(dir, &start))
        {
            prefix.pop();
            prefix.append(&mut chain);
            chain = prefix;
        }
        Ok((chain, magic, mnt_id))
    }

    pub async fn resolve_exec(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<Arc<dyn Inode>> {
        let inode = match landlock::active(task) {
            Some(domain) => {
                let (chain, _, _) = self
                    .walk_stable(path, root, mount::ROOT_MOUNT_ID, true, task)
                    .await?;
                landlock::check(&domain, &chain, EXECUTE | READ_FILE).await?;
                chain.last().unwrap().clone()
            }
            None => self.resolve_path(path, root, task).await?,
        };
        if self.is_noexec_fs(inode.id().fs_id()) {
            return Err(FsError::PermissionDenied.into());
        }
        Ok(inode)
    }

    async fn parent_chain(
        &self,
        path: &Path,
        parent: &Arc<dyn Inode>,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<Vec<Arc<dyn Inode>>> {
        let dir = path.parent().unwrap_or(Path::new("."));
        let (chain, _, _) = self
            .walk_stable(dir, root, mount::ROOT_MOUNT_ID, true, task)
            .await?;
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

    pub(crate) async fn resolve_parent_dir_from_mnt<'a>(
        &self,
        path: &'a Path,
        root: Arc<dyn Inode>,
        start_mnt: u64,
        task: &Arc<Task>,
    ) -> Result<(Arc<dyn Inode>, &'a str, u64)> {
        let name = path.file_name().ok_or(FsError::InvalidInput)?;
        let (parent, mnt_id) = match path.parent() {
            Some(p) => {
                self.resolve_path_with_mnt_from(p, root, true, start_mnt, task)
                    .await?
            }
            None => {
                let (r, mnt) = if path.is_absolute() {
                    (Self::path_base(path, task), mount::ROOT_MOUNT_ID)
                } else {
                    (root, start_mnt)
                };
                let mut m = mnt;
                let mut dummy = Vec::new();
                let dir = self.enter_mount(r, &mut m, &mut dummy, Some(task));
                (dir, m)
            }
        };
        if parent.getattr().await?.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }
        Ok((parent, name, mnt_id))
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
        let eff_path = src.path().filter(|p| p.is_absolute()).unwrap_or(path);
        let mut of = OpenFile::new(fops, flags);
        of.set_mnt_id(src.mnt_id());
        match inode {
            Some(i) => of.update(i, eff_path.to_owned()),
            None => of.set_path(eff_path.to_owned()),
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
        self.open_from_mnt(path, flags, root, mount::ROOT_MOUNT_ID, mode, task)
            .await
    }

    pub async fn open_from_mnt(
        &self,
        path: &Path,
        flags: OpenFlags,
        root: Arc<dyn Inode>,
        start_mnt: u64,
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
            Some(_) => {
                self.walk_stable(path, root.clone(), start_mnt, follow, task)
                    .await
            }
            None => {
                let (start, mnt) = if path.is_absolute() {
                    (Self::path_base(path, task), mount::ROOT_MOUNT_ID)
                } else {
                    (root.clone(), start_mnt)
                };
                self.walk_raw(path, start, follow, true, mnt, Some(task))
                    .await
            }
        };

        let (target_inode, magic_file, walked_mnt) = match resolve_result {
            Ok((chain, magic, mnt_id)) => {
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
                (chain.last().unwrap().clone(), magic, mnt_id)
            }
            Err(KernelError::Fs(FsError::NotFound)) if flags.contains(OpenFlags::O_CREAT) => {
                let (parent_inode, file_name, parent_mnt) = self
                    .resolve_parent_dir_from_mnt(path, root.clone(), start_mnt, task)
                    .await?;
                self.check_mount_writable(parent_mnt, task)?;
                let pattr = parent_inode.getattr().await?;
                self.check_dir_write_dac(&pattr, task)?;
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
                assign_created_owner(&parent_inode, &target_inode, task).await;
                notify_create(parent_inode.id(), file_name, false).await;
                (target_inode, None, parent_mnt)
            }
            Err(e) => return Err(e),
        };
        let target_mnt = magic_file.as_ref().map_or(walked_mnt, |f| f.mnt_id());

        let attr = target_inode.getattr().await?;
        if flags.contains(OpenFlags::O_DIRECTORY) && attr.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }
        if attr.file_type == FileType::Directory
            && (flags.contains(OpenFlags::O_WRONLY) || flags.contains(OpenFlags::O_RDWR))
        {
            return Err(FsError::IsADirectory.into());
        }
        let is_wr = flags.contains(OpenFlags::O_WRONLY) || flags.contains(OpenFlags::O_RDWR);
        if !flags.contains(OpenFlags::O_PATH)
            && (is_wr || flags.contains(OpenFlags::O_TRUNC))
            && attr.file_type == FileType::File
        {
            self.check_mount_writable(target_mnt, task)?;
        }
        let eff_path = magic_file
            .as_ref()
            .and_then(|s| s.path())
            .filter(|p| p.is_absolute())
            .unwrap_or(path);
        if let Some(src) = &magic_file
            && let Some(of) = Self::reopen_magic_link(src, flags, eff_path).await?
        {
            return Ok(of);
        }
        if flags.contains(OpenFlags::O_PATH) {
            let mut of = OpenFile::new(Box::new(syscalls::mount::OpenTreeFile::empty()), flags);
            of.update(target_inode, eff_path.to_owned());
            of.set_mnt_id(target_mnt);
            return Ok(Arc::new(of));
        }
        if flags.contains(OpenFlags::O_TRUNC) && attr.file_type == FileType::File && is_wr {
            target_inode.truncate(0).await?;
            notify_modify(target_inode.id()).await;
        }
        let fops: Box<dyn fops::FileOps> = match attr.file_type {
            FileType::File => Box::new(RegFile::new(target_inode.clone())),
            FileType::Directory => Box::new(DirFile::new(target_inode.clone())),
            FileType::Symlink => return Err(FsError::Loop.into()),
            FileType::BlockDevice(_) => return Err(FsError::NoDevice.into()),
            FileType::CharDevice(d) => {
                let mut of = open_char_device(d, flags, Some((target_inode, eff_path)))?;
                if let Some(f) = Arc::get_mut(&mut of) {
                    f.set_mnt_id(target_mnt);
                }
                return Ok(of);
            }
            FileType::Fifo => {
                pipe::open_pipe_chan(Some(mp_key(target_inode.id())), None, flags).await?
            }
            FileType::Socket => return Err(FsError::NoDeviceOrAddress.into()),
        };
        let mut open_file = OpenFile::new(fops, flags);
        open_file.update(target_inode, eff_path.to_owned());
        open_file.set_mnt_id(target_mnt);
        Ok(Arc::new(open_file))
    }

    async fn check_parent_ll(
        &self,
        path: &Path,
        parent: &Arc<dyn Inode>,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
        access: u64,
    ) -> Result<()> {
        if landlock::active(task).is_some() {
            let chain = self.parent_chain(path, parent, root, task).await?;
            landlock::check_in(task, &chain, access).await?;
        }
        Ok(())
    }

    pub fn path_base(path: &Path, task: &Arc<Task>) -> Arc<dyn Inode> {
        match xattr::resolve_base_for_path(path.is_absolute()) {
            xattr::XattrResolveBase::Root => task.fs.root_inode(),
            xattr::XattrResolveBase::Cwd => task.fs.cwd_inode(),
        }
    }

    pub async fn create_socket_at_from_mnt(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        start_mnt: u64,
        mode: FilePermissions,
        task: &Arc<Task>,
    ) -> Result<elysia_lib::fs::InodeId> {
        let (parent, name, parent_mnt) = self
            .resolve_parent_dir_from_mnt(path, root, start_mnt, task)
            .await?;
        self.check_mount_writable(parent_mnt, task)?;
        let pattr = parent.getattr().await?;
        self.check_dir_write_dac(&pattr, task)?;
        let inode = parent
            .create(name, FileType::Socket, mode, Some(date()))
            .await?;
        assign_created_owner(&parent, &inode, task).await;
        notify_create(parent.id(), name, false).await;
        Ok(inode.id())
    }

    pub async fn create_socket(
        &self,
        path: &Path,
        task: &Arc<Task>,
    ) -> Result<elysia_lib::fs::InodeId> {
        let root = Self::path_base(path, task);
        let start_mnt = if path.is_absolute() {
            mount::ROOT_MOUNT_ID
        } else {
            let cwd = alloc::string::String::from(task.fs.cwd_path().as_str());
            self.resolve_start_mnt(Some(&cwd), task).await
        };
        let mask = task.fs.umask() as u16;
        let mode = FilePermissions::from_bits_retain(0o777 & !mask);
        self.create_socket_at_from_mnt(path, root, start_mnt, mode, task)
            .await
    }

    #[cfg_attr(target_arch = "aarch64", expect(dead_code))]
    pub async fn mkdir(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        mode: FilePermissions,
        task: &Arc<Task>,
    ) -> Result<()> {
        self.mkdir_from_mnt(path, root, mount::ROOT_MOUNT_ID, mode, task)
            .await
    }

    pub async fn mkdir_from_mnt(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        start_mnt: u64,
        mode: FilePermissions,
        task: &Arc<Task>,
    ) -> Result<()> {
        match self
            .resolve_path_from_mnt(path, root.clone(), start_mnt, task)
            .await
        {
            Ok(_) => Err(FsError::AlreadyExists.into()),
            Err(KernelError::Fs(FsError::NotFound)) => {
                let (parent, name, parent_mnt) = self
                    .resolve_parent_dir_from_mnt(path, root.clone(), start_mnt, task)
                    .await?;
                self.check_mount_writable(parent_mnt, task)?;
                let pattr = parent.getattr().await?;
                self.check_dir_write_dac(&pattr, task)?;
                self.check_parent_ll(path, &parent, root, task, MAKE_DIR)
                    .await?;
                let dir = parent
                    .create(name, FileType::Directory, mode, Some(date()))
                    .await?;
                assign_created_owner(&parent, &dir, task).await;
                notify_create(parent.id(), name, true).await;
                Ok(())
            }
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
        self.unlink_from_mnt(path, root, mount::ROOT_MOUNT_ID, remove_dir, task)
            .await
    }

    pub async fn unlink_from_mnt(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        start_mnt: u64,
        remove_dir: bool,
        task: &Arc<Task>,
    ) -> Result<()> {
        let (target, target_mnt) = self
            .resolve_path_with_mnt_from(path, root.clone(), false, start_mnt, task)
            .await?;
        let attr = target.getattr().await?;
        match attr.file_type {
            FileType::Directory if !remove_dir => return Err(FsError::IsADirectory.into()),
            FileType::Directory => {}
            _ if remove_dir => return Err(FsError::NotADirectory.into()),
            _ => {}
        }
        // Reject removing an active mount point root with EBUSY.
        if self.is_mount_root_in(target.id(), target_mnt, Some(task)) {
            return Err(FsError::Busy.into());
        }
        let (parent, name, parent_mnt) = self
            .resolve_parent_dir_from_mnt(path, root.clone(), start_mnt, task)
            .await?;
        self.check_mount_writable(parent_mnt, task)?;
        let pattr = parent.getattr().await?;
        self.check_dir_write_dac(&pattr, task)?;
        {
            let creds = task.creds.lock_save_irq();
            if attr.permissions.contains(FilePermissions::S_ISVTX)
                && attr.uid != creds.euid()
                && pattr.uid != creds.euid()
            {
                creds.caps().check_capable(CapabilitiesFlags::CAP_FOWNER)?;
            }
        }
        let req = if remove_dir { REMOVE_DIR } else { REMOVE_FILE };
        self.check_parent_ll(path, &parent, root, task, req).await?;
        parent.unlink(name).await?;
        let is_dir = attr.file_type == FileType::Directory;
        if attr.file_type == FileType::Socket {
            crate::net::unix::unbind_inode(target.id());
        }
        if attr.nlinks <= 1 {
            xattr_fallback::clear_inode(target.id());
        }
        notify_delete(parent.id(), name, is_dir).await;
        notify_delete_self(target.id(), is_dir).await;
        Ok(())
    }

    pub async fn link(
        &self,
        target: Arc<dyn Inode>,
        new_parent: Arc<dyn Inode>,
        name: &str,
    ) -> Result<()> {
        new_parent.link(name, target).await?;
        notify_create(new_parent.id(), name, false).await;
        Ok(())
    }

    pub async fn symlink_from_mnt(
        &self,
        target: &Path,
        link: &Path,
        root: Arc<dyn Inode>,
        start_mnt: u64,
        task: &Arc<Task>,
    ) -> Result<()> {
        match self
            .resolve_path_nofollow_from_mnt(link, root.clone(), start_mnt, task)
            .await
        {
            Ok(_) => Err(FsError::AlreadyExists.into()),
            Err(KernelError::Fs(FsError::NotFound)) => {
                let (parent, name, parent_mnt) = self
                    .resolve_parent_dir_from_mnt(link, root.clone(), start_mnt, task)
                    .await?;
                self.check_mount_writable(parent_mnt, task)?;
                let pattr = parent.getattr().await?;
                self.check_dir_write_dac(&pattr, task)?;
                self.check_parent_ll(link, &parent, root, task, MAKE_SYM)
                    .await?;
                parent.symlink(name, target).await?;
                if let Ok(link_inode) = parent.lookup(name).await {
                    assign_created_owner(&parent, &link_inode, task).await;
                }
                notify_create(parent.id(), name, false).await;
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

    pub async fn sync_all(&self) -> Result<()> {
        let filesystems: Vec<_> = self
            .state
            .lock_save_irq()
            .filesystems
            .values()
            .cloned()
            .collect();
        for fs in filesystems {
            let _ = fs.sync().await;
        }
        Ok(())
    }

    pub async fn sync(&self, inode: Arc<dyn Inode>) -> Result<()> {
        let fs = self
            .state
            .lock_save_irq()
            .get_fs(inode.id())
            .ok_or(FsError::NoDevice)?;
        fs.sync().await
    }
}

/// Assigns POSIX creator ownership (`euid`, and parent `gid` if `S_ISGID` is
/// set on the parent directory, otherwise `egid`) to a newly created inode.
/// Filesystems that do not support `setattr` (e.g. FAT32) are ignored.
pub(crate) async fn assign_created_owner(
    parent: &Arc<dyn Inode>,
    child: &Arc<dyn Inode>,
    task: &Arc<Task>,
) {
    let (euid, egid) = {
        let creds = task.creds.lock_save_irq();
        (creds.euid(), creds.egid())
    };
    let Ok(pattr) = parent.getattr().await else {
        return;
    };
    let target_gid = if pattr.permissions.contains(FilePermissions::S_ISGID) {
        pattr.gid
    } else {
        egid
    };
    let Ok(mut attr) = child.getattr().await else {
        return;
    };
    if attr.uid != euid || attr.gid != target_gid {
        attr.uid = euid;
        attr.gid = target_gid;
        let _ = child.setattr(attr).await;
    }
}

pub(crate) fn open_char_device(
    d: CharDevDescriptor,
    flags: OpenFlags,
    target: Option<(Arc<dyn Inode>, &Path)>,
) -> Result<Arc<OpenFile>> {
    let drv = DM.lock_save_irq().find_char_driver(d.major);
    let dev = drv.ok_or(FsError::NoDevice)?.get_device(d.minor);
    let mut of = dev.ok_or(FsError::NoDevice)?.open(flags)?;
    if let (Some((inode, p)), Some(f)) = (target, Arc::get_mut(&mut of)) {
        f.update(inode, p.to_owned());
    }
    Ok(of)
}

pub static VFS: VFS = VFS::new();

#[cfg(test)]
mod tests {
    use crate::fs::VFS;
    use elysia_macros::ktest;

    #[ktest]
    async fn test_sync_all() {
        VFS.sync_all().await.unwrap();
    }
}
