//! Pure-safe `#![no_std]` device virtual filesystem (`devfs`).
//!
//! Stores character-device nodes (`dev_t` major/minor descriptors) at `/dev/<name>`
//! and on-demand subdirectories `/dev/<dir>/<name>` with an initial `/dev/shm`
//! directory.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    string::{String, ToString},
    sync::{Arc, Weak},
};
use async_trait::async_trait;
use core::any::Any;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;

/// Bounded `devpts` pseudo-filesystem for `/dev/pts`.
pub mod devpts;
pub use devpts::{
    DEVPTS_DEFAULT_SLAVE_MODE, DEVPTS_FS_ID, DEVPTS_MAGIC, DEVPTS_MAX_PTYS, DevPtsFs, PTMX_DEV,
    UNIX98_PTY_SLAVE_MAJOR, parse_pty_name,
};
use elysia_core::{
    CpuOps,
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
use sync::spinlock::SpinLockIrq as SpinLock;
use vfs::{
    DEVFS_ID, DirStream, Dirent, FileType, Filesystem, Inode, InodeId,
    attr::{FileAttr, FilePermissions},
    pathbuf::PathBuf,
};

/// Hard cap on character-device, symlink, and subdirectory nodes in [`DevFs`] (`CWE-400`).
pub const MAX_DEVFS_NODES: u64 = 4096;
/// Maximum allowed device node component name length in bytes.
pub const MAX_DEVFS_NAME_LEN: usize = 255;
/// Maximum allowed symbolic link target length in bytes (`CWE-400`).
pub const MAX_SYMLINK_TARGET_LEN: usize = 4096;

/// Validates a `/dev` symbolic link target string.
pub fn validate_symlink_target(target: &str) -> Result<()> {
    if target.is_empty() || target.len() > MAX_SYMLINK_TARGET_LEN || target.as_bytes().contains(&0)
    {
        return Err(FsError::InvalidInput.into());
    }
    Ok(())
}

/// Validates a `/dev` node or subdirectory name against traversal and control bytes.
pub fn validate_dev_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > MAX_DEVFS_NAME_LEN
        || name
            .bytes()
            .any(|b| b == b'/' || b == b'\\' || b == 0 || b < 0x20 || b == 0x7f)
    {
        return Err(FsError::InvalidInput.into());
    }
    Ok(())
}

struct DevFsCounters {
    next_inode_id: AtomicU64,
    node_count: AtomicU64,
}

impl DevFsCounters {
    fn alloc_inode_id(&self) -> Result<InodeId> {
        let mut cur = self.next_inode_id.load(Ordering::Acquire);
        loop {
            if cur == u64::MAX {
                return Err(KernelError::TooLarge);
            }
            match self.next_inode_id.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(InodeId::from_fsid_and_inodeid(DEVFS_ID, cur)),
                Err(actual) => cur = actual,
            }
        }
    }

    fn reserve_node_slot(&self) -> Result<()> {
        let mut cur = self.node_count.load(Ordering::Acquire);
        loop {
            if cur >= MAX_DEVFS_NODES {
                return Err(KernelError::TooLarge);
            }
            match self.node_count.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    fn release_node_slot(&self) {
        let mut cur = self.node_count.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(1);
            match self.node_count.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// In-memory device virtual filesystem parameterized over CPU interrupt-save ops.
pub struct DevFs<C: CpuOps> {
    root: Arc<DevFsINode<C>>,
    counters: Arc<DevFsCounters>,
}

impl<C: CpuOps + Send + Sync + 'static> DevFs<C> {
    /// Creates a new [`DevFs`] populated with `/shm`, `/pts`, `/fd -> /proc/self/fd`, and `/ptmx -> pts/ptmx`.
    #[must_use]
    pub fn new() -> Arc<Self> {
        let counters = Arc::new(DevFsCounters {
            next_inode_id: AtomicU64::new(5),
            node_count: AtomicU64::new(5),
        });
        let root_inode = Arc::new_cyclic(|root_weak| {
            let shm = Arc::new_cyclic(|w| DevFsINode {
                id: InodeId::from_fsid_and_inodeid(DEVFS_ID, 1),
                attr: SpinLock::new(FileAttr {
                    file_type: FileType::Directory,
                    permissions: FilePermissions::from_bits_retain(0o755),
                    ..FileAttr::default()
                }),
                kind: InodeKind::Directory(SpinLock::new(BTreeMap::new())),
                counters: counters.clone(),
                this: w.clone(),
                parent: root_weak.clone(),
            });
            let fd_link = Arc::new_cyclic(|w| DevFsINode {
                id: InodeId::from_fsid_and_inodeid(DEVFS_ID, 2),
                attr: SpinLock::new(FileAttr {
                    id: InodeId::from_fsid_and_inodeid(DEVFS_ID, 2),
                    file_type: FileType::Symlink,
                    permissions: FilePermissions::from_bits_retain(0o777),
                    ..FileAttr::default()
                }),
                kind: InodeKind::Symlink("/proc/self/fd".to_string()),
                counters: counters.clone(),
                this: w.clone(),
                parent: root_weak.clone(),
            });
            let pts = Arc::new_cyclic(|w| DevFsINode {
                id: InodeId::from_fsid_and_inodeid(DEVFS_ID, 3),
                attr: SpinLock::new(FileAttr {
                    id: InodeId::from_fsid_and_inodeid(DEVFS_ID, 3),
                    file_type: FileType::Directory,
                    permissions: FilePermissions::from_bits_retain(0o755),
                    ..FileAttr::default()
                }),
                kind: InodeKind::Directory(SpinLock::new(BTreeMap::new())),
                counters: counters.clone(),
                this: w.clone(),
                parent: root_weak.clone(),
            });
            let ptmx_link = Arc::new_cyclic(|w| DevFsINode {
                id: InodeId::from_fsid_and_inodeid(DEVFS_ID, 4),
                attr: SpinLock::new(FileAttr {
                    id: InodeId::from_fsid_and_inodeid(DEVFS_ID, 4),
                    file_type: FileType::Symlink,
                    permissions: FilePermissions::from_bits_retain(0o777),
                    ..FileAttr::default()
                }),
                kind: InodeKind::Symlink("pts/ptmx".to_string()),
                counters: counters.clone(),
                this: w.clone(),
                parent: root_weak.clone(),
            });
            let mut root_children = BTreeMap::new();
            root_children.insert("shm".to_string(), shm);
            root_children.insert("fd".to_string(), fd_link);
            root_children.insert("pts".to_string(), pts);
            root_children.insert("ptmx".to_string(), ptmx_link);
            DevFsINode {
                id: InodeId::from_fsid_and_inodeid(DEVFS_ID, 0),
                attr: SpinLock::new(FileAttr {
                    file_type: FileType::Directory,
                    permissions: FilePermissions::from_bits_retain(0o755),
                    ..FileAttr::default()
                }),
                kind: InodeKind::Directory(SpinLock::new(root_children)),
                counters: counters.clone(),
                this: root_weak.clone(),
                parent: root_weak.clone(),
            }
        });

        Arc::new(Self {
            root: root_inode,
            counters,
        })
    }

    fn alloc_inode_id(&self) -> Result<InodeId> {
        self.counters.alloc_inode_id()
    }

    fn reserve_node_slot(&self) -> Result<()> {
        self.counters.reserve_node_slot()
    }

    fn release_node_slot(&self) {
        self.counters.release_node_slot();
    }

    /// Creates a symbolic link at `/dev/<name>` pointing to `target`.
    pub fn symlink(&self, name: String, target: String) -> Result<()> {
        validate_dev_name(&name)?;
        validate_symlink_target(&target)?;
        let InodeKind::Directory(ref children) = self.root.kind else {
            return Err(FsError::InvalidFs.into());
        };

        let mut children = children.lock_save_irq();
        if children.contains_key(&name) {
            return Err(KernelError::InUse);
        }

        self.reserve_node_slot()?;
        let id = match self.alloc_inode_id() {
            Ok(id) => id,
            Err(err) => {
                self.release_node_slot();
                return Err(err);
            }
        };

        let root_weak = Arc::downgrade(&self.root);
        let new_inode = Arc::new_cyclic(|w| DevFsINode {
            id,
            attr: SpinLock::new(FileAttr {
                id,
                file_type: FileType::Symlink,
                permissions: FilePermissions::from_bits_retain(0o777),
                ..FileAttr::default()
            }),
            kind: InodeKind::Symlink(target),
            counters: self.counters.clone(),
            this: w.clone(),
            parent: root_weak,
        });

        children.insert(name, new_inode);
        Ok(())
    }

    /// Creates a character device node at `/dev/<name>`.
    pub fn mknod(
        &self,
        name: String,
        device_id: CharDevDescriptor,
        permissions: FilePermissions,
    ) -> Result<()> {
        validate_dev_name(&name)?;
        let InodeKind::Directory(ref children) = self.root.kind else {
            return Err(FsError::InvalidFs.into());
        };

        let mut children = children.lock_save_irq();
        if children.contains_key(&name) {
            return Err(KernelError::InUse);
        }

        self.reserve_node_slot()?;
        let id = match self.alloc_inode_id() {
            Ok(id) => id,
            Err(err) => {
                self.release_node_slot();
                return Err(err);
            }
        };

        let root_weak = Arc::downgrade(&self.root);
        let new_inode = Arc::new_cyclic(|w| DevFsINode {
            id,
            attr: SpinLock::new(FileAttr {
                id,
                file_type: FileType::CharDevice(device_id),
                permissions,
                ..FileAttr::default()
            }),
            kind: InodeKind::CharDevice { device_id },
            counters: self.counters.clone(),
            this: w.clone(),
            parent: root_weak,
        });

        children.insert(name, new_inode);
        Ok(())
    }

    /// Creates a block device node at `/dev/<name>`.
    pub fn mknod_block(
        &self,
        name: String,
        device_id: CharDevDescriptor,
        permissions: FilePermissions,
    ) -> Result<()> {
        validate_dev_name(&name)?;
        let InodeKind::Directory(ref children) = self.root.kind else {
            return Err(FsError::InvalidFs.into());
        };

        let mut children = children.lock_save_irq();
        if children.contains_key(&name) {
            return Err(KernelError::InUse);
        }

        self.reserve_node_slot()?;
        let id = match self.alloc_inode_id() {
            Ok(id) => id,
            Err(err) => {
                self.release_node_slot();
                return Err(err);
            }
        };

        let root_weak = Arc::downgrade(&self.root);
        let new_inode = Arc::new_cyclic(|w| DevFsINode {
            id,
            attr: SpinLock::new(FileAttr {
                id,
                file_type: FileType::BlockDevice(device_id),
                permissions,
                ..FileAttr::default()
            }),
            kind: InodeKind::BlockDevice { device_id },
            counters: self.counters.clone(),
            this: w.clone(),
            parent: root_weak,
        });

        children.insert(name, new_inode);
        Ok(())
    }

    /// Creates a symbolic link at `/dev/<dir_components...>/<name>` pointing to `target`,
    /// creating intermediate subdirectories on demand within [`MAX_DEVFS_NODES`].
    pub fn symlink_in_path(&self, dir_components: &[&str], name: &str, target: &str) -> Result<()> {
        if dir_components.len() > 8 {
            return Err(FsError::InvalidInput.into());
        }
        for comp in dir_components {
            validate_dev_name(comp)?;
        }
        validate_dev_name(name)?;
        validate_symlink_target(target)?;

        let mut current = self.root.clone();
        for comp in dir_components {
            let InodeKind::Directory(ref children) = current.kind else {
                return Err(FsError::NotADirectory.into());
            };
            let next = {
                let mut map = children.lock_save_irq();
                if let Some(existing) = map.get(*comp) {
                    existing.clone()
                } else {
                    self.reserve_node_slot()?;
                    let dir_id = match self.alloc_inode_id() {
                        Ok(id) => id,
                        Err(err) => {
                            self.release_node_slot();
                            return Err(err);
                        }
                    };
                    let parent_weak = Arc::downgrade(&current);
                    let created = Arc::new_cyclic(|w| DevFsINode {
                        id: dir_id,
                        attr: SpinLock::new(FileAttr {
                            id: dir_id,
                            file_type: FileType::Directory,
                            permissions: FilePermissions::from_bits_retain(0o755),
                            ..FileAttr::default()
                        }),
                        kind: InodeKind::Directory(SpinLock::new(BTreeMap::new())),
                        counters: self.counters.clone(),
                        this: w.clone(),
                        parent: parent_weak,
                    });
                    map.insert((*comp).to_string(), created.clone());
                    created
                }
            };
            current = next;
        }

        let InodeKind::Directory(ref leaf_children) = current.kind else {
            return Err(FsError::NotADirectory.into());
        };
        let mut children = leaf_children.lock_save_irq();
        if children.contains_key(name) {
            return Err(KernelError::InUse);
        }
        self.reserve_node_slot()?;
        let id = match self.alloc_inode_id() {
            Ok(id) => id,
            Err(err) => {
                self.release_node_slot();
                return Err(err);
            }
        };
        let parent_weak = Arc::downgrade(&current);
        let link = Arc::new_cyclic(|w| DevFsINode {
            id,
            attr: SpinLock::new(FileAttr {
                id,
                file_type: FileType::Symlink,
                permissions: FilePermissions::from_bits_retain(0o777),
                ..FileAttr::default()
            }),
            kind: InodeKind::Symlink(target.to_string()),
            counters: self.counters.clone(),
            this: w.clone(),
            parent: parent_weak,
        });
        children.insert(name.to_string(), link);
        Ok(())
    }

    /// Creates a character device node at `/dev/<dir_name>/<name>`, creating
    /// `/dev/<dir_name>` on demand if missing.
    pub fn mknod_in_dir(
        &self,
        dir_name: &str,
        name: &str,
        device_id: CharDevDescriptor,
        permissions: FilePermissions,
    ) -> Result<()> {
        validate_dev_name(dir_name)?;
        validate_dev_name(name)?;
        let InodeKind::Directory(ref root_children) = self.root.kind else {
            return Err(FsError::InvalidFs.into());
        };

        let subdir = {
            let mut root_map = root_children.lock_save_irq();
            if let Some(existing) = root_map.get(dir_name) {
                existing.clone()
            } else {
                self.reserve_node_slot()?;
                let dir_id = match self.alloc_inode_id() {
                    Ok(id) => id,
                    Err(err) => {
                        self.release_node_slot();
                        return Err(err);
                    }
                };
                let root_weak = Arc::downgrade(&self.root);
                let created = Arc::new_cyclic(|w| DevFsINode {
                    id: dir_id,
                    attr: SpinLock::new(FileAttr {
                        id: dir_id,
                        file_type: FileType::Directory,
                        permissions: FilePermissions::from_bits_retain(0o755),
                        ..FileAttr::default()
                    }),
                    kind: InodeKind::Directory(SpinLock::new(BTreeMap::new())),
                    counters: self.counters.clone(),
                    this: w.clone(),
                    parent: root_weak,
                });
                root_map.insert(dir_name.to_string(), created.clone());
                created
            }
        };

        let InodeKind::Directory(ref dir_children) = subdir.kind else {
            return Err(FsError::NotADirectory.into());
        };

        let mut children = dir_children.lock_save_irq();
        if children.contains_key(name) {
            return Err(KernelError::InUse);
        }

        self.reserve_node_slot()?;
        let id = match self.alloc_inode_id() {
            Ok(id) => id,
            Err(err) => {
                self.release_node_slot();
                return Err(err);
            }
        };
        let parent_weak = Arc::downgrade(&subdir);
        let new_inode = Arc::new_cyclic(|w| DevFsINode {
            id,
            attr: SpinLock::new(FileAttr {
                id,
                file_type: FileType::CharDevice(device_id),
                permissions,
                ..FileAttr::default()
            }),
            kind: InodeKind::CharDevice { device_id },
            counters: self.counters.clone(),
            this: w.clone(),
            parent: parent_weak,
        });
        children.insert(name.to_string(), new_inode);
        Ok(())
    }

    /// Removes a device node under `/dev/<dir_name>/<name>`, returning `true` if present.
    pub fn unlink_in_dir(&self, dir_name: &str, name: &str) -> bool {
        if validate_dev_name(dir_name).is_err() || validate_dev_name(name).is_err() {
            return false;
        }
        let InodeKind::Directory(ref root_children) = self.root.kind else {
            return false;
        };
        let subdir = {
            let root_map = root_children.lock_save_irq();
            root_map.get(dir_name).cloned()
        };
        let Some(subdir) = subdir else {
            return false;
        };
        let InodeKind::Directory(ref dir_children) = subdir.kind else {
            return false;
        };
        let removed = dir_children.lock_save_irq().remove(name).is_some();
        if removed {
            self.release_node_slot();
        }
        removed
    }
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static> Filesystem for DevFs<C> {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(self.root.clone())
    }

    fn id(&self) -> u64 {
        DEVFS_ID
    }

    fn magic(&self) -> u64 {
        0x0102_1994
    }
}

enum InodeKind<C: CpuOps> {
    Directory(SpinLock<BTreeMap<String, Arc<DevFsINode<C>>>, C>),
    CharDevice { device_id: CharDevDescriptor },
    BlockDevice { device_id: CharDevDescriptor },
    Symlink(String),
}

struct DevDirStreamer<C: CpuOps> {
    children: BTreeMap<String, Arc<DevFsINode<C>>>,
    idx: usize,
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static> DirStream for DevDirStreamer<C> {
    async fn next_entry(&mut self) -> Result<Option<Dirent>> {
        if let Some((name, inode)) = self.children.iter().nth(self.idx) {
            self.idx += 1;

            Ok(Some(Dirent {
                id: inode.id,
                name: name.clone(),
                file_type: inode.attr.lock_save_irq().file_type,
                offset: self.idx as u64,
            }))
        } else {
            Ok(None)
        }
    }
}

struct DevFsINode<C: CpuOps> {
    id: InodeId,
    attr: SpinLock<FileAttr, C>,
    kind: InodeKind<C>,
    counters: Arc<DevFsCounters>,
    this: Weak<Self>,
    parent: Weak<Self>,
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static> Inode for DevFsINode<C> {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        match &self.kind {
            InodeKind::Directory(children) => {
                if name == "." {
                    return self
                        .this
                        .upgrade()
                        .map(|n| n as Arc<dyn Inode>)
                        .ok_or_else(|| FsError::InvalidFs.into());
                }
                if name == ".." {
                    return self
                        .parent
                        .upgrade()
                        .or_else(|| self.this.upgrade())
                        .map(|n| n as Arc<dyn Inode>)
                        .ok_or_else(|| FsError::InvalidFs.into());
                }
                let children = children.lock_save_irq();
                children
                    .get(name)
                    .map(|inode| inode.clone() as Arc<dyn Inode>)
                    .ok_or_else(|| FsError::NotFound.into())
            }
            InodeKind::CharDevice { .. }
            | InodeKind::BlockDevice { .. }
            | InodeKind::Symlink(_) => Err(FsError::NotADirectory.into()),
        }
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let mut attr = self.attr.lock_save_irq().clone();
        if let InodeKind::CharDevice { device_id } = self.kind {
            attr.file_type = FileType::CharDevice(device_id);
        } else if let InodeKind::BlockDevice { device_id } = self.kind {
            attr.file_type = FileType::BlockDevice(device_id);
        } else if matches!(self.kind, InodeKind::Symlink(_)) {
            attr.file_type = FileType::Symlink;
        }
        Ok(attr)
    }

    async fn readlink(&self) -> Result<PathBuf> {
        match &self.kind {
            InodeKind::Symlink(target) => Ok(PathBuf::from(target.as_str())),
            _ => Err(FsError::InvalidInput.into()),
        }
    }

    async fn symlink(&self, name: &str, target: &vfs::path::Path) -> Result<()> {
        validate_dev_name(name)?;
        validate_symlink_target(target.as_str())?;
        let InodeKind::Directory(ref children) = self.kind else {
            return Err(FsError::NotADirectory.into());
        };
        let mut children = children.lock_save_irq();
        if children.contains_key(name) {
            return Err(FsError::AlreadyExists.into());
        }
        self.counters.reserve_node_slot()?;
        let id = match self.counters.alloc_inode_id() {
            Ok(id) => id,
            Err(err) => {
                self.counters.release_node_slot();
                return Err(err);
            }
        };
        let parent_weak = self.this.clone();
        let node = Arc::new_cyclic(|w| DevFsINode {
            id,
            attr: SpinLock::new(FileAttr {
                id,
                file_type: FileType::Symlink,
                permissions: FilePermissions::from_bits_retain(0o777),
                ..FileAttr::default()
            }),
            kind: InodeKind::Symlink(target.as_str().to_string()),
            counters: self.counters.clone(),
            this: w.clone(),
            parent: parent_weak,
        });
        children.insert(name.to_string(), node);
        Ok(())
    }

    async fn setattr(&self, attr: FileAttr) -> Result<()> {
        let mut cur = self.attr.lock_save_irq();
        cur.permissions = attr.permissions;
        cur.uid = attr.uid;
        cur.gid = attr.gid;
        Ok(())
    }

    async fn create(
        &self,
        name: &str,
        _file_type: FileType,
        _permissions: FilePermissions,
        _time: Option<Duration>,
    ) -> Result<Arc<dyn Inode>> {
        match &self.kind {
            InodeKind::Directory(children) => {
                validate_dev_name(name)?;
                if children.lock_save_irq().contains_key(name) {
                    return Err(FsError::AlreadyExists.into());
                }
                Err(KernelError::NotPermitted)
            }
            InodeKind::CharDevice { .. }
            | InodeKind::BlockDevice { .. }
            | InodeKind::Symlink(_) => Err(FsError::NotADirectory.into()),
        }
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        match &self.kind {
            InodeKind::Directory(children) => {
                let children = children.lock_save_irq().clone();
                Ok(Box::new(DevDirStreamer {
                    children,
                    idx: start_offset as usize,
                }))
            }
            InodeKind::CharDevice { .. }
            | InodeKind::BlockDevice { .. }
            | InodeKind::Symlink(_) => Err(FsError::NotADirectory.into()),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use elysia_core::test::MockCpuOps;

    use super::*;

    type TestDevFs = DevFs<MockCpuOps>;

    #[tokio::test]
    async fn root_contains_shm_directory_and_id() {
        let fs = TestDevFs::new();
        assert_eq!(fs.id(), DEVFS_ID);
        assert_eq!(fs.magic(), 0x0102_1994);
        let root = fs.root_inode().await.expect("root");
        let shm = root.lookup("shm").await.expect("shm");
        assert_eq!(
            shm.getattr().await.expect("attr").file_type,
            FileType::Directory
        );
        let pts = root.lookup("pts").await.expect("pts");
        assert_eq!(
            pts.getattr().await.expect("attr").file_type,
            FileType::Directory
        );
        let ptmx = root.lookup("ptmx").await.expect("ptmx");
        assert_eq!(
            ptmx.getattr().await.expect("ptmx attr").file_type,
            FileType::Symlink
        );
        assert_eq!(
            ptmx.readlink().await.expect("ptmx link").as_str(),
            "pts/ptmx"
        );
        assert_eq!(
            root.create(
                "pts",
                FileType::Directory,
                FilePermissions::from_bits_retain(0o755),
                None,
            )
            .await
            .err(),
            Some(FsError::AlreadyExists.into())
        );
        assert_eq!(
            root.create(
                "newdir",
                FileType::Directory,
                FilePermissions::from_bits_retain(0o755),
                None,
            )
            .await
            .err(),
            Some(KernelError::NotPermitted)
        );
        let mut attr = pts.getattr().await.expect("pts attr");
        attr.permissions = FilePermissions::from_bits_retain(0o700);
        pts.setattr(attr).await.expect("pts setattr");
        assert_eq!(
            pts.getattr().await.expect("pts attr2").permissions.bits(),
            0o700
        );
    }

    #[tokio::test]
    async fn mknod_creates_char_device_and_rejects_duplicates() {
        let fs = TestDevFs::new();
        let desc = CharDevDescriptor { major: 1, minor: 3 };
        let perms = FilePermissions::from_bits_retain(0o666);
        fs.mknod("null".to_string(), desc, perms)
            .expect("mknod null");
        assert_eq!(
            fs.mknod("null".to_string(), desc, perms),
            Err(KernelError::InUse)
        );
        let node = fs
            .root_inode()
            .await
            .expect("root")
            .lookup("null")
            .await
            .expect("lookup null");
        let attr = node.getattr().await.expect("getattr");
        assert_eq!(attr.file_type, FileType::CharDevice(desc));
        assert_eq!(attr.permissions.bits(), perms.bits());
        assert!(node.lookup("child").await.is_err());
    }

    #[tokio::test]
    async fn mknod_in_dir_and_unlink_in_dir() {
        let fs = TestDevFs::new();
        let desc = CharDevDescriptor {
            major: 13,
            minor: 64,
        };
        let perms = FilePermissions::from_bits_retain(0o600);
        fs.mknod_in_dir("input", "event0", desc, perms)
            .expect("mknod input/event0");
        assert_eq!(
            fs.mknod_in_dir("input", "event0", desc, perms),
            Err(KernelError::InUse)
        );
        let dir = fs
            .root_inode()
            .await
            .expect("root")
            .lookup("input")
            .await
            .expect("input dir");
        assert_eq!(
            dir.lookup("event0")
                .await
                .expect("event0")
                .getattr()
                .await
                .expect("attr")
                .file_type,
            FileType::CharDevice(desc)
        );
        assert!(fs.unlink_in_dir("input", "event0"));
        assert!(!fs.unlink_in_dir("input", "event0"));
        assert!(!fs.unlink_in_dir("missing", "event0"));
    }

    #[tokio::test]
    async fn mknod_in_dir_rejects_existing_char_device_parent() {
        let fs = TestDevFs::new();
        let desc = CharDevDescriptor { major: 1, minor: 5 };
        fs.mknod("zero".to_string(), desc, FilePermissions::empty())
            .expect("mknod zero");
        assert!(
            fs.mknod_in_dir("zero", "sub", desc, FilePermissions::empty())
                .is_err()
        );
    }

    #[tokio::test]
    async fn readdir_lists_and_paginates_entries() {
        let fs = TestDevFs::new();
        let desc = CharDevDescriptor { major: 1, minor: 3 };
        fs.mknod("alpha".to_string(), desc, FilePermissions::empty())
            .expect("alpha");
        let root = fs.root_inode().await.expect("root");
        let mut s = root.readdir(0).await.expect("readdir");
        let mut names = alloc::vec::Vec::new();
        while let Some(d) = s.next_entry().await.expect("next") {
            names.push(d.name);
        }
        assert_eq!(names, alloc::vec!["alpha", "fd", "ptmx", "pts", "shm"]);
        let mut s2 = root.readdir(1).await.expect("readdir offset 1");
        assert_eq!(
            s2.next_entry().await.expect("next").map(|d| d.name),
            Some("fd".to_string())
        );
        assert_eq!(
            s2.next_entry().await.expect("next").map(|d| d.name),
            Some("ptmx".to_string())
        );
        assert_eq!(
            s2.next_entry().await.expect("next").map(|d| d.name),
            Some("pts".to_string())
        );
        assert_eq!(
            s2.next_entry().await.expect("next").map(|d| d.name),
            Some("shm".to_string())
        );
        assert!(s2.next_entry().await.expect("end").is_none());
    }

    #[tokio::test]
    async fn devfs_fd_symlink_and_validation() {
        let fs = TestDevFs::new();
        let root = fs.root_inode().await.expect("root");
        let fd = root.lookup("fd").await.expect("/dev/fd");
        assert_eq!(
            fd.getattr().await.expect("attr").file_type,
            FileType::Symlink
        );
        assert_eq!(
            fd.readlink().await.expect("readlink").as_str(),
            "/proc/self/fd"
        );
        assert!(fd.lookup("0").await.is_err());

        assert!(
            fs.symlink("bad/name".to_string(), "/proc/self/fd".to_string())
                .is_err()
        );
        assert!(fs.symlink("empty".to_string(), String::new()).is_err());
        assert!(
            fs.symlink("nul".to_string(), "/proc\0fd".to_string())
                .is_err()
        );
        assert!(
            fs.symlink(
                "too_long".to_string(),
                "a".repeat(MAX_SYMLINK_TARGET_LEN + 1)
            )
            .is_err()
        );
        fs.symlink("stderr".to_string(), "/proc/self/fd/2".to_string())
            .expect("symlink stderr");
        assert_eq!(
            fs.symlink("stderr".to_string(), "/proc/self/fd/2".to_string()),
            Err(KernelError::InUse)
        );
        let stderr = root.lookup("stderr").await.expect("stderr");
        assert_eq!(
            stderr.readlink().await.expect("readlink").as_str(),
            "/proc/self/fd/2"
        );
        // VFS Inode::symlink works directly on /dev directories (for systemd /dev/stdin).
        root.symlink("stdin", vfs::path::Path::new("/proc/self/fd/0"))
            .await
            .expect("inode symlink stdin");
        assert_eq!(
            root.lookup("stdin")
                .await
                .expect("stdin")
                .readlink()
                .await
                .expect("readlink stdin")
                .as_str(),
            "/proc/self/fd/0"
        );
        assert_eq!(
            root.symlink("stdin", vfs::path::Path::new("/proc/self/fd/0"))
                .await,
            Err(FsError::AlreadyExists.into())
        );
        assert_eq!(root.readlink().await, Err(FsError::InvalidInput.into()));
    }

    #[test]
    fn devfs_rejects_traversal_names_and_enforces_bounds() {
        let fs = TestDevFs::new();
        let desc = CharDevDescriptor { major: 1, minor: 3 };
        let perms = FilePermissions::from_bits_retain(0o666);
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b", "a\nb"] {
            assert!(fs.mknod(bad.to_string(), desc, perms).is_err());
            assert!(fs.mknod_block(bad.to_string(), desc, perms).is_err());
            assert!(fs.mknod_in_dir(bad, "ok", desc, perms).is_err());
            assert!(fs.symlink_in_path(&[bad], "ok", "../../x").is_err());
            assert!(!fs.unlink_in_dir(bad, "ok"));
        }
    }

    #[tokio::test]
    async fn devfs_block_node_and_nested_by_label_symlinks() {
        let fs = TestDevFs::new();
        let desc = CharDevDescriptor {
            major: 259,
            minor: 1,
        };
        fs.mknod_block(
            "nvme0n1p1".to_string(),
            desc,
            FilePermissions::from_bits_retain(0o660),
        )
        .expect("mknod_block");
        assert!(
            fs.mknod_block(
                "nvme0n1p1".to_string(),
                desc,
                FilePermissions::from_bits_retain(0o660),
            )
            .is_err()
        );
        fs.symlink_in_path(&["disk", "by-label"], "ESP", "../../nvme0n1p1")
            .expect("ESP symlink");
        fs.symlink_in_path(&["disk", "by-label"], "nixos", "../../nvme0n1p2")
            .expect("nixos symlink");
        assert!(
            fs.symlink_in_path(&["disk", "by-label"], "ESP", "../../dup")
                .is_err()
        );
        let root = fs.root_inode().await.expect("root");
        let blk = root.lookup("nvme0n1p1").await.expect("nvme0n1p1");
        assert_eq!(
            blk.getattr().await.expect("getattr").file_type,
            FileType::BlockDevice(desc)
        );
        assert!(blk.lookup("x").await.is_err());
        let disk = root.lookup("disk").await.expect("disk");
        let by_label = disk.lookup("by-label").await.expect("by-label");
        let esp = by_label.lookup("ESP").await.expect("ESP");
        assert_eq!(
            esp.readlink().await.expect("readlink").as_str(),
            "../../nvme0n1p1"
        );
    }

    #[tokio::test]
    async fn lookup_dot_and_dotdot_traverse_hierarchy() {
        let fs = TestDevFs::new();
        let root = fs.root_inode().await.expect("root");
        assert_eq!(root.lookup(".").await.expect("root .").id(), root.id());
        assert_eq!(root.lookup("..").await.expect("root ..").id(), root.id());
        fs.symlink_in_path(&["disk", "by-label"], "ESP", "../../nvme0n1p1")
            .expect("by-label/ESP");
        let disk = root.lookup("disk").await.expect("disk");
        let by_label = disk.lookup("by-label").await.expect("by-label");
        assert_eq!(
            by_label.lookup(".").await.expect("by-label .").id(),
            by_label.id()
        );
        assert_eq!(
            by_label.lookup("..").await.expect("by-label ..").id(),
            disk.id()
        );
        assert_eq!(disk.lookup("..").await.expect("disk ..").id(), root.id());
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use elysia_core::test::MockCpuOps;
    use loom::thread;

    #[test]
    fn loom_alloc_inode_id_unique_and_node_slot_bounded() {
        loom::model(|| {
            let fs = Arc::new(DevFs::<MockCpuOps>::new());
            // Start near MAX_DEVFS_NODES to exhaustively test concurrent cap race.
            fs.counters
                .node_count
                .store(MAX_DEVFS_NODES - 1, Ordering::Release);
            let f1 = Arc::clone(&fs);
            let f2 = Arc::clone(&fs);
            let t1 = thread::spawn(move || {
                let id = f1.alloc_inode_id().expect("id1").inode_id();
                let got = f1.reserve_node_slot().is_ok();
                if got {
                    f1.release_node_slot();
                }
                (id, got)
            });
            let t2 = thread::spawn(move || {
                let id = f2.alloc_inode_id().expect("id2").inode_id();
                let got = f2.reserve_node_slot().is_ok();
                if got {
                    f2.release_node_slot();
                }
                (id, got)
            });
            let (id1, _) = t1.join().expect("t1");
            let (id2, _) = t2.join().expect("t2");
            assert_ne!(id1, id2);
            assert_eq!(
                fs.counters.node_count.load(Ordering::Acquire),
                MAX_DEVFS_NODES - 1
            );
        });
    }
}
