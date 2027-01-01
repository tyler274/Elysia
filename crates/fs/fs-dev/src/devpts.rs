//! Pure-safe `#![no_std]` `devpts` pseudo-filesystem for `/dev/pts`.
//!
//! Exposes a bounded PTY slot allocator, fixed `/ptmx` character device
//! (`5:2`), and dynamically allocated `/dev/pts/<N>` slave nodes (`136:N`).
//! Mutating directory operations (`mkdir`, `unlink`, directory `setattr`)
//! fail closed with [`KernelError::NotPermitted`] (`EPERM`) instead of `ENOSYS`.

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    string::ToString,
    sync::{Arc, Weak},
    vec::Vec,
};
use async_trait::async_trait;
use core::any::Any;
use core::time::Duration;
use elysia_core::{
    CpuOps,
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
};
use proc::ids::{Gid, Uid};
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
/// Linux `UNIX98_PTY_SLAVE_MAJOR` (`136`, `/dev/pts/<N>`).
pub const UNIX98_PTY_SLAVE_MAJOR: u64 = 136;
/// Default permissions for newly allocated `/dev/pts/<N>` slave nodes.
pub const DEVPTS_DEFAULT_SLAVE_MODE: u16 = 0o620;

const DEVPTS_BITMAP_WORDS: usize = (DEVPTS_MAX_PTYS as usize) / 64;

fn parse_pty_name_bytes(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || (bytes.len() > 1 && bytes[0] == b'0') {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
        if val >= DEVPTS_MAX_PTYS {
            return None;
        }
    }
    Some(val)
}

/// Parses a canonical decimal PTY slave name (`"0"`, `"1"`, ..., `< DEVPTS_MAX_PTYS`),
/// rejecting leading zeros, signs, non-digits, and out-of-range indices.
#[must_use]
pub fn parse_pty_name(name: &str) -> Option<u32> {
    parse_pty_name_bytes(name.as_bytes())
}

#[derive(Clone, Copy)]
struct SlaveMeta {
    id: InodeId,
    uid: Uid,
    gid: Gid,
    permissions: FilePermissions,
}

struct DevPtsSlots {
    words: [u64; DEVPTS_BITMAP_WORDS],
    active: usize,
    slaves: BTreeMap<u32, SlaveMeta>,
}

impl DevPtsSlots {
    const fn new() -> Self {
        Self {
            words: [0; DEVPTS_BITMAP_WORDS],
            active: 0,
            slaves: BTreeMap::new(),
        }
    }
}

/// Bounded in-memory `devpts` pseudo-filesystem mounted at `/dev/pts`.
pub struct DevPtsFs<C: CpuOps> {
    root: Arc<DevPtsRoot<C>>,
    ptmx: Arc<DevPtsPtmx<C>>,
    allocated: SpinLock<DevPtsSlots, C>,
}

impl<C: CpuOps + Send + Sync + 'static> DevPtsFs<C> {
    /// Creates a new [`DevPtsFs`] instance containing `/ptmx`.
    #[must_use]
    pub fn new() -> Arc<Self> {
        let ptmx_id = InodeId::from_fsid_and_inodeid(DEVPTS_FS_ID, 1);
        let ptmx = Arc::new(DevPtsPtmx {
            id: ptmx_id,
            attr: SpinLock::new(FileAttr {
                id: ptmx_id,
                file_type: FileType::CharDevice(PTMX_DEV),
                permissions: FilePermissions::from_bits_retain(0o666),
                ..FileAttr::default()
            }),
        });
        Arc::new_cyclic(|this| {
            let root = Arc::new(DevPtsRoot {
                id: InodeId::from_fsid_and_inodeid(DEVPTS_FS_ID, 0),
                ptmx: ptmx.clone(),
                fs: this.clone(),
            });
            Self {
                root,
                ptmx,
                allocated: SpinLock::new(DevPtsSlots::new()),
            }
        })
    }

    /// Allocates the lowest available PTY slave number below [`DEVPTS_MAX_PTYS`]
    /// with root ownership (`0:0`).
    pub fn alloc_pty(&self) -> Result<u32> {
        self.alloc_pty_with_owner(Uid::new(0), Gid::new(0))
    }

    /// Allocates the lowest available PTY slave number below [`DEVPTS_MAX_PTYS`]
    /// owned by `(uid, gid)`.
    pub fn alloc_pty_with_owner(&self, uid: Uid, gid: Gid) -> Result<u32> {
        let mut slots = self.allocated.lock_save_irq();
        if slots.active >= DEVPTS_MAX_PTYS as usize {
            return Err(KernelError::NoSpace);
        }
        for (word_idx, word) in slots.words.iter_mut().enumerate() {
            let bit = word.trailing_ones();
            if bit < 64 {
                let idx = (word_idx as u32) * 64 + bit;
                *word |= 1u64 << bit;
                slots.active += 1;
                let id = InodeId::from_fsid_and_inodeid(DEVPTS_FS_ID, u64::from(idx) + 2);
                slots.slaves.insert(
                    idx,
                    SlaveMeta {
                        id,
                        uid,
                        gid,
                        permissions: FilePermissions::from_bits_retain(DEVPTS_DEFAULT_SLAVE_MODE),
                    },
                );
                return Ok(idx);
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
            slots.slaves.remove(&idx);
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

    fn lookup_slave(self: &Arc<Self>, idx: u32) -> Option<Arc<DevPtsSlave<C>>> {
        let meta = *self.allocated.lock_save_irq().slaves.get(&idx)?;
        Some(Arc::new(DevPtsSlave {
            idx,
            id: meta.id,
            fs: Arc::downgrade(self),
        }))
    }

    fn active_slave_entries(&self) -> Vec<(u32, InodeId)> {
        self.allocated
            .lock_save_irq()
            .slaves
            .iter()
            .map(|(&idx, m)| (idx, m.id))
            .collect()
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
    ptmx: Arc<DevPtsPtmx<C>>,
    fs: Weak<DevPtsFs<C>>,
}

struct DevPtsPtmx<C: CpuOps> {
    id: InodeId,
    attr: SpinLock<FileAttr, C>,
}

struct DevPtsSlave<C: CpuOps> {
    idx: u32,
    id: InodeId,
    fs: Weak<DevPtsFs<C>>,
}

struct DevPtsDirStream {
    entries: Vec<Dirent>,
    idx: usize,
}

#[async_trait]
impl DirStream for DevPtsDirStream {
    async fn next_entry(&mut self) -> Result<Option<Dirent>> {
        let Some(entry) = self.entries.get(self.idx).cloned() else {
            return Ok(None);
        };
        self.idx += 1;
        Ok(Some(entry))
    }
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static> Inode for DevPtsRoot<C> {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        if name == "ptmx" {
            return Ok(self.ptmx.clone());
        }
        let idx = parse_pty_name(name).ok_or(FsError::NotFound)?;
        let fs = self.fs.upgrade().ok_or(FsError::InvalidFs)?;
        fs.lookup_slave(idx)
            .map(|s| s as Arc<dyn Inode>)
            .ok_or_else(|| FsError::NotFound.into())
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
        if let Some(idx) = parse_pty_name(name)
            && let Some(fs) = self.fs.upgrade()
            && fs.lookup_slave(idx).is_some()
        {
            return Err(FsError::AlreadyExists.into());
        }
        Err(KernelError::NotPermitted)
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let mut entries = Vec::new();
        entries.push(Dirent {
            id: self.ptmx.id,
            name: "ptmx".to_string(),
            file_type: FileType::CharDevice(PTMX_DEV),
            offset: 1,
        });
        if let Some(fs) = self.fs.upgrade() {
            for (pos, (idx, id)) in fs.active_slave_entries().into_iter().enumerate() {
                entries.push(Dirent {
                    id,
                    name: idx.to_string(),
                    file_type: FileType::CharDevice(CharDevDescriptor {
                        major: UNIX98_PTY_SLAVE_MAJOR,
                        minor: u64::from(idx),
                    }),
                    offset: (pos as u64) + 2,
                });
            }
        }
        let idx = usize::try_from(start_offset).unwrap_or(entries.len());
        Ok(Box::new(DevPtsDirStream { entries, idx }))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static> Inode for DevPtsSlave<C> {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, _name: &str) -> Result<Arc<dyn Inode>> {
        Err(FsError::NotADirectory.into())
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let fs = self.fs.upgrade().ok_or(FsError::NotFound)?;
        let sm = *fs
            .allocated
            .lock_save_irq()
            .slaves
            .get(&self.idx)
            .ok_or(FsError::NotFound)?;
        Ok(FileAttr {
            id: self.id,
            file_type: FileType::CharDevice(CharDevDescriptor {
                major: UNIX98_PTY_SLAVE_MAJOR,
                minor: u64::from(self.idx),
            }),
            permissions: sm.permissions,
            nlinks: 1,
            uid: sm.uid,
            gid: sm.gid,
            ..FileAttr::default()
        })
    }

    async fn setattr(&self, attr: FileAttr) -> Result<()> {
        let fs = self.fs.upgrade().ok_or(FsError::NotFound)?;
        let mut slots = fs.allocated.lock_save_irq();
        let sm = slots.slaves.get_mut(&self.idx).ok_or(FsError::NotFound)?;
        sm.uid = attr.uid;
        sm.gid = attr.gid;
        sm.permissions = attr.permissions;
        Ok(())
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

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static> Inode for DevPtsPtmx<C> {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, _name: &str) -> Result<Arc<dyn Inode>> {
        Err(FsError::NotADirectory.into())
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(self.attr.lock_save_irq().clone())
    }

    async fn setattr(&self, attr: FileAttr) -> Result<()> {
        let mut cur = self.attr.lock_save_irq();
        cur.permissions = attr.permissions;
        cur.uid = attr.uid;
        cur.gid = attr.gid;
        cur.atime = attr.atime;
        cur.mtime = attr.mtime;
        cur.ctime = attr.ctime;
        Ok(())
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
        let ptmx_orig = ptmx.getattr().await.expect("ptmx attr");
        let mut ptmx_new = ptmx_orig.clone();
        ptmx_new.id = InodeId::from_fsid_and_inodeid(DEVPTS_FS_ID, 999);
        ptmx_new.file_type = FileType::File;
        ptmx_new.permissions = FilePermissions::from_bits_retain(0o600);
        ptmx_new.uid = Uid::new(30001);
        ptmx_new.gid = Gid::new(30002);
        ptmx_new.atime = Duration::from_secs(10);
        ptmx_new.mtime = Duration::from_secs(20);
        ptmx_new.ctime = Duration::from_secs(30);
        ptmx.setattr(ptmx_new).await.expect("ptmx setattr");
        let ptmx_updated = ptmx.getattr().await.expect("ptmx updated attr");
        assert_eq!(ptmx_updated.id, ptmx_orig.id);
        assert_eq!(ptmx_updated.file_type, FileType::CharDevice(PTMX_DEV));
        assert_eq!(ptmx_updated.permissions.bits(), 0o600);
        assert_eq!(ptmx_updated.uid, Uid::new(30001));
        assert_eq!(ptmx_updated.gid, Gid::new(30002));
        assert_eq!(ptmx_updated.atime, Duration::from_secs(10));
        assert_eq!(ptmx_updated.mtime, Duration::from_secs(20));
        assert_eq!(ptmx_updated.ctime, Duration::from_secs(30));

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

    #[tokio::test]
    async fn devpts_slave_lookup_readdir_and_setattr() {
        let fs = TestDevPts::new();
        let root = fs.root_inode().await.expect("root");
        assert!(root.lookup("0").await.is_err());
        assert_eq!(parse_pty_name("0"), Some(0));
        assert_eq!(parse_pty_name("1023"), Some(1023));
        assert_eq!(parse_pty_name("1024"), None);
        assert_eq!(parse_pty_name("00"), None);
        assert_eq!(parse_pty_name("01"), None);
        assert_eq!(parse_pty_name("+1"), None);
        assert_eq!(parse_pty_name(""), None);

        let idx = fs
            .alloc_pty_with_owner(Uid::new(1000), Gid::new(5))
            .expect("alloc");
        assert_eq!(idx, 0);
        let slave = root.lookup("0").await.expect("slave 0");
        let mut attr = slave.getattr().await.expect("getattr");
        assert_eq!(
            attr.file_type,
            FileType::CharDevice(CharDevDescriptor {
                major: UNIX98_PTY_SLAVE_MAJOR,
                minor: 0,
            })
        );
        assert_eq!(attr.uid, Uid::new(1000));
        assert_eq!(attr.gid, Gid::new(5));
        assert_eq!(attr.permissions.bits(), DEVPTS_DEFAULT_SLAVE_MODE);

        attr.permissions = FilePermissions::from_bits_retain(0o600);
        attr.uid = Uid::new(30001);
        slave.setattr(attr).await.expect("setattr");
        let updated = slave.getattr().await.expect("getattr2");
        assert_eq!(updated.uid, Uid::new(30001));
        assert_eq!(updated.permissions.bits(), 0o600);

        let mut s = root.readdir(0).await.expect("readdir");
        assert_eq!(
            s.next_entry().await.expect("e1").map(|d| d.name),
            Some("ptmx".to_string())
        );
        assert_eq!(
            s.next_entry().await.expect("e2").map(|d| d.name),
            Some("0".to_string())
        );
        assert!(s.next_entry().await.expect("end").is_none());

        assert!(fs.release_pty(0));
        assert!(root.lookup("0").await.is_err());
        assert!(slave.getattr().await.is_err());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_parse_pty_name_bounded_and_canonical() {
        let len: usize = (kani::any::<u8>() as usize) % 5;
        let mut buf = [0u8; 4];
        let mut i = 0;
        while i < len {
            buf[i] = kani::any();
            i += 1;
        }
        let slice = &buf[..len];
        if let Some(idx) = parse_pty_name_bytes(slice) {
            assert!(idx < DEVPTS_MAX_PTYS);
            assert!(!slice.is_empty());
            assert!(slice.len() == 1 || slice[0] != b'0');
        }
    }
}
