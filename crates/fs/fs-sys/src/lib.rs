//! Pure-safe `#![no_std]` static `sysfs` virtual filesystem.
//!
//! Exposes `/sys/{block,dev/{block,char},devices,firmware,fs/cgroup,kernel}`
//! with deterministic non-zero inode IDs derived via `FxHasher` and dynamic
//! `/sys/block/<dev>/<attr>` entries supplied through [`SysfsBlockProvider`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use async_trait::async_trait;
use core::hash::Hasher;
use elysia_core::error::{FsError, KernelError, Result};
use vfs::{
    DirStream, Dirent, FileType, Filesystem, Inode, InodeId, SYSFS_ID, SimpleDirStream,
    attr::{FileAttr, FilePermissions},
};

/// Linux `SYSFS_MAGIC`.
pub const SYSFS_MAGIC: u64 = 0x6265_6572;

/// Virtual page size reported for sysfs attribute files (matching Linux).
const SYSFS_ATTR_SIZE: u64 = 4096;
/// Standard read-only directory mode for virtual sysfs directories (`dr-xr-xr-x`).
pub const SYSFS_DIR_MODE: u16 = 0o555;
/// Maximum allowed dynamic path depth under `/sys/class/...` (`CWE-400`).
pub const MAX_SYSFS_PATH_SEGMENTS: usize = 32;
/// Maximum allowed sysfs attribute component length in bytes.
pub const MAX_SYSFS_NAME_LEN: usize = 255;

/// Validates a sysfs path component against traversal, separators, and control bytes.
pub fn validate_sysfs_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > MAX_SYSFS_NAME_LEN
        || name
            .bytes()
            .any(|b| b == b'/' || b == b'\\' || b == 0 || b < 0x20 || b == 0x7f)
    {
        return Err(KernelError::Fs(FsError::InvalidInput));
    }
    Ok(())
}

/// Callbacks implementing a single `/sys/block/<dev>/<attr>` attribute file.
pub trait SysfsAttrOps: Send + Sync {
    /// POSIX permission bits (e.g. `0o444`, `0o644`, `0o200`).
    fn mode(&self) -> u16;

    /// Renders the attribute's current text contents.
    fn read(&self) -> Result<String> {
        Err(KernelError::Fs(FsError::PermissionDenied))
    }

    /// Parses and applies a text write at offset `0`.
    fn write(&self, _raw: &str) -> Result<()> {
        Err(KernelError::Fs(FsError::ReadOnlyFilesystem))
    }
}

/// Read-only static text implementation of [`SysfsAttrOps`].
pub struct StaticSysfsAttr {
    mode: u16,
    value: String,
}

impl StaticSysfsAttr {
    /// Creates a `0o444` read-only sysfs attribute returning `value`.
    #[must_use]
    pub fn read_only(value: impl Into<String>) -> Self {
        Self {
            mode: 0o444,
            value: value.into(),
        }
    }
}

impl SysfsAttrOps for StaticSysfsAttr {
    fn mode(&self) -> u16 {
        self.mode
    }

    fn read(&self) -> Result<String> {
        Ok(self.value.clone())
    }
}

/// Builds the canonical read-only `/sys/block/<dev>` and `/sys/class/block/<dev>`
/// attribute pairs for a non-removable read-write disk or partition.
#[must_use]
pub fn block_device_sysfs_attrs(size_bytes: u64, lba_size: usize) -> [(&'static str, String); 4] {
    [
        ("size", alloc::format!("{}\n", size_bytes / 512)),
        ("ro", String::from("0\n")),
        ("removable", String::from("0\n")),
        ("logical_block_size", alloc::format!("{lba_size}\n")),
    ]
}

/// Builds the canonical read-only `/sys/class/net/<ifname>` attribute pairs.
#[must_use]
pub fn net_device_sysfs_attrs(
    mac: [u8; 6],
    mtu: usize,
    ifindex: u32,
) -> [(&'static str, String); 6] {
    [
        (
            "address",
            alloc::format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n",
                mac[0],
                mac[1],
                mac[2],
                mac[3],
                mac[4],
                mac[5]
            ),
        ),
        ("operstate", String::from("up\n")),
        ("mtu", alloc::format!("{mtu}\n")),
        ("type", String::from("1\n")),
        ("carrier", String::from("1\n")),
        ("ifindex", alloc::format!("{ifindex}\n")),
    ]
}

/// Dynamic registry backing `/sys/block/<dev>/<attr>` nodes.
pub trait SysfsBlockProvider: Send + Sync {
    /// Sorted names of registered block devices under `/sys/block/`.
    fn devices(&self) -> Vec<String>;

    /// Sorted attribute names under `/sys/block/<dev>/`, or `None` if unknown.
    fn attrs(&self, dev: &str) -> Option<Vec<String>>;

    /// Looks up the attribute handler for `/sys/block/<dev>/<attr>`.
    fn lookup_attr(&self, dev: &str, attr: &str) -> Option<Arc<dyn SysfsAttrOps>>;
}

/// One entry returned by [`SysfsClassProvider`] under `/sys/class/...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SysfsClassEntryKind {
    /// Virtual subdirectory.
    Dir,
    /// Virtual attribute file.
    Attr,
}

/// Static read-only PCI function descriptor exposed under `/sys/bus/pci/devices/<bdf>/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysfsPciDevice {
    /// Canonical PCI BDF address (`DDDD:BB:DD.F`).
    pub bdf: String,
    /// 16-bit PCI vendor ID.
    pub vendor: u16,
    /// 16-bit PCI device ID.
    pub device: u16,
    /// 24-bit PCI class code (`class << 16 | subclass << 8 | prog_if`).
    pub class: u32,
    /// 16-bit PCI subsystem vendor ID.
    pub subsystem_vendor: u16,
    /// 16-bit PCI subsystem device ID.
    pub subsystem_device: u16,
    /// Optional bound driver name emitted as `DRIVER=<name>` in `uevent`.
    pub driver: Option<String>,
}

/// Validates a canonical PCI BDF address string (`DDDD:BB:DD.F`).
#[must_use]
pub fn is_valid_pci_bdf(bdf: &str) -> bool {
    let b = bdf.as_bytes();
    if b.len() != 12 {
        return false;
    }
    let is_hex = |c: u8| c.is_ascii_hexdigit();
    is_hex(b[0])
        && is_hex(b[1])
        && is_hex(b[2])
        && is_hex(b[3])
        && b[4] == b':'
        && is_hex(b[5])
        && is_hex(b[6])
        && b[7] == b':'
        && is_hex(b[8])
        && is_hex(b[9])
        && b[10] == b'.'
        && (b'0'..=b'7').contains(&b[11])
}

/// Builds the canonical read-only `/sys/bus/pci/devices/<bdf>/` attribute pairs.
#[must_use]
pub fn pci_device_sysfs_attrs(dev: &SysfsPciDevice) -> [(&'static str, String); 6] {
    let class24 = dev.class & 0x00FF_FFFF;
    let mut uevent = alloc::format!(
        "PCI_CLASS={class24:06X}\nPCI_ID={:04X}:{:04X}\nPCI_SUBSYS_ID={:04X}:{:04X}\nPCI_SLOT_NAME={}\n",
        dev.vendor,
        dev.device,
        dev.subsystem_vendor,
        dev.subsystem_device,
        dev.bdf,
    );
    if let Some(driver) = &dev.driver
        && !driver.is_empty()
    {
        uevent.push_str("DRIVER=");
        uevent.push_str(driver);
        uevent.push('\n');
    }
    [
        ("vendor", alloc::format!("0x{:04x}\n", dev.vendor)),
        ("device", alloc::format!("0x{:04x}\n", dev.device)),
        ("class", alloc::format!("0x{class24:06x}\n")),
        (
            "subsystem_vendor",
            alloc::format!("0x{:04x}\n", dev.subsystem_vendor),
        ),
        (
            "subsystem_device",
            alloc::format!("0x{:04x}\n", dev.subsystem_device),
        ),
        ("uevent", uevent),
    ]
}

/// Dynamic registry backing `/sys/bus/pci/devices/<bdf>/<attr>` nodes.
pub trait SysfsPciProvider: Send + Sync {
    /// Sorted canonical BDF addresses under `/sys/bus/pci/devices/`.
    fn devices(&self) -> Vec<String>;

    /// Sorted attribute names under `/sys/bus/pci/devices/<bdf>/`, or `None` if unknown.
    fn attrs(&self, bdf: &str) -> Option<Vec<String>>;

    /// Looks up the attribute handler for `/sys/bus/pci/devices/<bdf>/<attr>`.
    fn lookup_attr(&self, bdf: &str, attr: &str) -> Option<Arc<dyn SysfsAttrOps>>;
}

struct EmptyPciProvider;

impl SysfsPciProvider for EmptyPciProvider {
    fn devices(&self) -> Vec<String> {
        Vec::new()
    }

    fn attrs(&self, _bdf: &str) -> Option<Vec<String>> {
        None
    }

    fn lookup_attr(&self, _bdf: &str, _attr: &str) -> Option<Arc<dyn SysfsAttrOps>> {
        None
    }
}

fn merge_children(
    base: Option<Vec<(String, SysfsClassEntryKind)>>,
    extra: impl IntoIterator<Item = (String, SysfsClassEntryKind)>,
) -> Vec<(String, SysfsClassEntryKind)> {
    let mut map = BTreeMap::new();
    if let Some(items) = base {
        for (name, kind) in items {
            map.insert(name, kind);
        }
    }
    for (name, kind) in extra {
        map.entry(name).or_insert(kind);
    }
    map.into_iter().collect()
}

struct PciMergedBusProvider {
    inner: Arc<dyn SysfsClassProvider>,
    pci: Arc<dyn SysfsPciProvider>,
}

impl SysfsClassProvider for PciMergedBusProvider {
    fn children(&self, path: &[String]) -> Option<Vec<(String, SysfsClassEntryKind)>> {
        match path {
            [] => Some(merge_children(
                self.inner.children(path),
                [(String::from("pci"), SysfsClassEntryKind::Dir)],
            )),
            [a] if a == "pci" => Some(merge_children(
                self.inner.children(path),
                [(String::from("devices"), SysfsClassEntryKind::Dir)],
            )),
            [a, b] if a == "pci" && b == "devices" => {
                let extra = self
                    .pci
                    .devices()
                    .into_iter()
                    .filter(|bdf| is_valid_pci_bdf(bdf))
                    .map(|bdf| (bdf, SysfsClassEntryKind::Dir));
                Some(merge_children(self.inner.children(path), extra))
            }
            [a, b, bdf] if a == "pci" && b == "devices" => {
                if !is_valid_pci_bdf(bdf) {
                    return self.inner.children(path);
                }
                let pci_attrs = self.pci.attrs(bdf);
                let inner_children = self.inner.children(path);
                if pci_attrs.is_none() && inner_children.is_none() {
                    return None;
                }
                let extra = pci_attrs
                    .unwrap_or_default()
                    .into_iter()
                    .map(|name| (name, SysfsClassEntryKind::Attr));
                Some(merge_children(inner_children, extra))
            }
            _ => self.inner.children(path),
        }
    }

    fn lookup_attr(&self, path: &[String]) -> Option<Arc<dyn SysfsAttrOps>> {
        if let [a, b, bdf, attr] = path
            && a == "pci"
            && b == "devices"
            && is_valid_pci_bdf(bdf)
            && let Some(ops) = self.pci.lookup_attr(bdf, attr)
        {
            return Some(ops);
        }
        self.inner.lookup_attr(path)
    }
}

struct SkeletonMergedClassProvider {
    inner: Arc<dyn SysfsClassProvider>,
}

impl SysfsClassProvider for SkeletonMergedClassProvider {
    fn children(&self, path: &[String]) -> Option<Vec<(String, SysfsClassEntryKind)>> {
        match path {
            [] => Some(merge_children(
                self.inner.children(path),
                [
                    (String::from("drm"), SysfsClassEntryKind::Dir),
                    (String::from("sound"), SysfsClassEntryKind::Dir),
                ],
            )),
            [a] if a == "drm" || a == "sound" => {
                self.inner.children(path).or_else(|| Some(Vec::new()))
            }
            _ => self.inner.children(path),
        }
    }

    fn lookup_attr(&self, path: &[String]) -> Option<Arc<dyn SysfsAttrOps>> {
        self.inner.lookup_attr(path)
    }
}

/// Dynamic tree registry backing `/sys/class/<class>/...` hierarchies
/// (e.g. `/sys/class/infiniband/elysia0/ports/1/state`).
pub trait SysfsClassProvider: Send + Sync {
    /// Sorted immediate children `(name, kind)` under `path` (`&[]` is `/sys/class`).
    fn children(&self, path: &[String]) -> Option<Vec<(String, SysfsClassEntryKind)>>;

    /// Returns the attribute handler if `path` names a registered attribute file.
    fn lookup_attr(&self, path: &[String]) -> Option<Arc<dyn SysfsAttrOps>>;
}

struct EmptyClassProvider;

impl SysfsClassProvider for EmptyClassProvider {
    fn children(&self, path: &[String]) -> Option<Vec<(String, SysfsClassEntryKind)>> {
        path.is_empty().then(Vec::new)
    }

    fn lookup_attr(&self, _path: &[String]) -> Option<Arc<dyn SysfsAttrOps>> {
        None
    }
}

#[derive(Clone)]
struct ClassDirInode {
    id: InodeId,
    root_name: &'static str,
    path: Vec<String>,
    provider: Arc<dyn SysfsClassProvider>,
    root: Arc<RootInode>,
}

#[async_trait]
impl Inode for ClassDirInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            id: self.id,
            file_type: FileType::Directory,
            permissions: FilePermissions::from_bits_retain(SYSFS_DIR_MODE),
            ..FileAttr::default()
        })
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        if name == "." {
            return Ok(Arc::new(self.clone()));
        }
        if name == ".." {
            if self.path.is_empty() {
                return Ok(Arc::clone(&self.root) as Arc<dyn Inode>);
            }
            let parent_path = self.path[..self.path.len() - 1].to_vec();
            let parent_id = if parent_path.is_empty() {
                InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&["", self.root_name]))
            } else {
                let mut segs = Vec::with_capacity(parent_path.len() + 1);
                segs.push(self.root_name);
                for p in &parent_path {
                    segs.push(p.as_str());
                }
                InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&segs))
            };
            return Ok(Arc::new(Self {
                id: parent_id,
                root_name: self.root_name,
                path: parent_path,
                provider: Arc::clone(&self.provider),
                root: Arc::clone(&self.root),
            }));
        }
        validate_sysfs_name(name)?;
        if self.path.len() >= MAX_SYSFS_PATH_SEGMENTS {
            return Err(KernelError::Fs(FsError::InvalidInput));
        }
        let mut child_path = self.path.clone();
        child_path.push(name.to_string());
        let mut segs = Vec::with_capacity(child_path.len() + 1);
        segs.push(self.root_name);
        for p in &child_path {
            segs.push(p.as_str());
        }
        let inode_id = InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&segs));
        if let Some(ops) = self.provider.lookup_attr(&child_path) {
            return Ok(Arc::new(SysfsAttrInode::new(inode_id, ops)));
        }
        if self.provider.children(&child_path).is_some() {
            return Ok(Arc::new(Self {
                id: inode_id,
                root_name: self.root_name,
                path: child_path,
                provider: Arc::clone(&self.provider),
                root: Arc::clone(&self.root),
            }));
        }
        Err(KernelError::Fs(FsError::NotFound))
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let children = self
            .provider
            .children(&self.path)
            .ok_or(KernelError::Fs(FsError::NotFound))?;
        let mut entries = Vec::with_capacity(children.len());
        for (name, kind) in children {
            let mut segs = Vec::with_capacity(self.path.len() + 2);
            segs.push(self.root_name);
            for p in &self.path {
                segs.push(p.as_str());
            }
            segs.push(name.as_str());
            let file_type = match kind {
                SysfsClassEntryKind::Dir => FileType::Directory,
                SysfsClassEntryKind::Attr => FileType::File,
            };
            entries.push(Dirent {
                id: InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&segs)),
                name,
                offset: (entries.len() + 1) as u64,
                file_type,
            });
        }
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

struct EmptyBlockProvider;

impl SysfsBlockProvider for EmptyBlockProvider {
    fn devices(&self) -> Vec<String> {
        Vec::new()
    }

    fn attrs(&self, _dev: &str) -> Option<Vec<String>> {
        None
    }

    fn lookup_attr(&self, _dev: &str, _attr: &str) -> Option<Arc<dyn SysfsAttrOps>> {
        None
    }
}

struct SysfsAttrInode {
    id: InodeId,
    ops: Arc<dyn SysfsAttrOps>,
}

impl SysfsAttrInode {
    fn new(id: InodeId, ops: Arc<dyn SysfsAttrOps>) -> Self {
        Self { id, ops }
    }
}

#[async_trait]
impl Inode for SysfsAttrInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            id: self.id,
            size: SYSFS_ATTR_SIZE,
            file_type: FileType::File,
            permissions: FilePermissions::from_bits_retain(self.ops.mode()),
            ..FileAttr::default()
        })
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if (self.ops.mode() & 0o444) == 0 {
            return Err(KernelError::Fs(FsError::PermissionDenied));
        }
        let data = self.ops.read()?;
        let bytes = data.as_bytes();
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= bytes.len() {
            return Ok(0);
        }
        let n = (bytes.len() - start).min(buf.len());
        buf[..n].copy_from_slice(&bytes[start..start + n]);
        Ok(n)
    }

    async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        if offset != 0 {
            return Err(KernelError::InvalidValue);
        }
        if (self.ops.mode() & 0o222) == 0 {
            return Err(KernelError::Fs(FsError::ReadOnlyFilesystem));
        }
        let raw = core::str::from_utf8(buf).map_err(|_| KernelError::InvalidValue)?;
        self.ops.write(raw)?;
        Ok(buf.len())
    }

    async fn truncate(&self, _size: u64) -> Result<()> {
        if (self.ops.mode() & 0o222) == 0 {
            return Err(KernelError::Fs(FsError::ReadOnlyFilesystem));
        }
        // In Linux, kernfs/sysfs attributes ignore O_TRUNC/truncate so callers
        // such as `std::fs::write` and shell `>` redirection can write values.
        Ok(())
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

struct BlockDeviceInode {
    id: InodeId,
    dev: String,
    provider: Arc<dyn SysfsBlockProvider>,
    parent: Arc<BlockInode>,
}

impl BlockDeviceInode {
    fn new(
        id: InodeId,
        dev: String,
        provider: Arc<dyn SysfsBlockProvider>,
        parent: Arc<BlockInode>,
    ) -> Self {
        Self {
            id,
            dev,
            provider,
            parent,
        }
    }
}

#[async_trait]
impl Inode for BlockDeviceInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            id: self.id,
            file_type: FileType::Directory,
            permissions: FilePermissions::from_bits_retain(0o555),
            ..FileAttr::default()
        })
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        if name == "." {
            return Ok(Arc::new(Self {
                id: self.id,
                dev: self.dev.clone(),
                provider: Arc::clone(&self.provider),
                parent: Arc::clone(&self.parent),
            }));
        }
        if name == ".." {
            return Ok(Arc::clone(&self.parent) as Arc<dyn Inode>);
        }
        validate_sysfs_name(name)?;
        let ops = self
            .provider
            .lookup_attr(&self.dev, name)
            .ok_or(KernelError::Fs(FsError::NotFound))?;
        let inode_id =
            InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&["block", &self.dev, name]));
        Ok(Arc::new(SysfsAttrInode::new(inode_id, ops)))
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let attrs = self.provider.attrs(&self.dev).unwrap_or_default();
        let mut entries = Vec::with_capacity(attrs.len());
        for name in attrs {
            entries.push(Dirent {
                id: InodeId::from_fsid_and_inodeid(
                    SYSFS_ID,
                    get_inode_id(&["block", &self.dev, &name]),
                ),
                name,
                offset: (entries.len() + 1) as u64,
                file_type: FileType::File,
            });
        }
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

struct BlockInode {
    id: InodeId,
    provider: Arc<dyn SysfsBlockProvider>,
    root: Arc<RootInode>,
}

impl BlockInode {
    fn new(id: InodeId, provider: Arc<dyn SysfsBlockProvider>, root: Arc<RootInode>) -> Self {
        Self { id, provider, root }
    }
}

#[async_trait]
impl Inode for BlockInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            id: self.id,
            file_type: FileType::Directory,
            permissions: FilePermissions::from_bits_retain(0o555),
            ..FileAttr::default()
        })
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        if name == "." {
            return Ok(Arc::new(Self::new(
                self.id,
                Arc::clone(&self.provider),
                Arc::clone(&self.root),
            )));
        }
        if name == ".." {
            return Ok(Arc::clone(&self.root) as Arc<dyn Inode>);
        }
        validate_sysfs_name(name)?;
        if self.provider.attrs(name).is_none() {
            return Err(KernelError::Fs(FsError::NotFound));
        }
        let inode_id = InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&["block", name]));
        Ok(Arc::new(BlockDeviceInode::new(
            inode_id,
            name.to_string(),
            Arc::clone(&self.provider),
            Arc::new(Self::new(
                self.id,
                Arc::clone(&self.provider),
                Arc::clone(&self.root),
            )),
        )))
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let devices = self.provider.devices();
        let mut entries = Vec::with_capacity(devices.len());
        for name in devices {
            entries.push(Dirent {
                id: InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&["block", &name])),
                name,
                offset: (entries.len() + 1) as u64,
                file_type: FileType::Directory,
            });
        }
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// Deterministically generates a non-zero inode ID for `path_segments`.
#[must_use]
pub fn get_inode_id(path_segments: &[&str]) -> u64 {
    let mut hasher = rustc_hash::FxHasher::default();
    hasher.write(b"sysfs");
    for segment in path_segments {
        hasher.write(segment.as_bytes());
    }
    let hash = hasher.finish();
    assert_ne!(hash, 0, "Generated inode ID cannot be zero");
    hash
}

macro_rules! static_dir {
    ($name:ident, $path:expr, $( $entry_name:expr => $entry_type:expr, $entry_ident:ident ),* $(,)? ) => {
        #[derive(Clone)]
        struct $name {
            id: InodeId,
            attr: FileAttr,
            parent: Arc<dyn Inode>,
        }

        impl $name {
            fn new(id: InodeId, parent: Arc<dyn Inode>) -> Self {
                Self {
                    id,
                    attr: FileAttr {
                        id,
                        file_type: FileType::Directory,
                        permissions: FilePermissions::from_bits_retain(SYSFS_DIR_MODE),
                        ..FileAttr::default()
                    },
                    parent,
                }
            }

            const fn num_entries() -> usize {
                0 $(+ { let _ = $entry_name; 1 })*
            }
        }

        #[async_trait]
        impl Inode for $name {
            fn id(&self) -> InodeId {
                self.id
            }

            async fn getattr(&self) -> Result<FileAttr> {
                Ok(self.attr.clone())
            }

            async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
                if name == "." {
                    return Ok(Arc::new(self.clone()));
                }
                if name == ".." {
                    return Ok(Arc::clone(&self.parent));
                }
                validate_sysfs_name(name)?;
                match name {
                    $(
                        $entry_name => {
                            let inode_id = InodeId::from_fsid_and_inodeid(
                                SYSFS_ID,
                                get_inode_id(&[$path, $entry_name]),
                            );
                            Ok(Arc::new($entry_ident::new(inode_id, Arc::new(self.clone()))))
                        },
                    )*
                    _ => Err(KernelError::Fs(FsError::NotFound)),
                }
            }

            async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
                #[allow(unused_mut)]
                let mut entries: Vec<Dirent> = Vec::with_capacity(Self::num_entries());
                $(
                    entries.push(Dirent {
                        id: InodeId::from_fsid_and_inodeid(
                            SYSFS_ID,
                            get_inode_id(&[$path, $entry_name]),
                        ),
                        name: $entry_name.to_string(),
                        offset: (entries.len() + 1) as u64,
                        file_type: $entry_type,
                    });
                )*
                Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
            }

            fn as_any(&self) -> &dyn core::any::Any {
                self
            }
        }
    };
}

static_dir! {
    DevBlockInode,
    "dev/block",
}

static_dir! {
    DevCharInode,
    "dev/char",
}

static_dir! {
    DevInode,
    "dev",
    "block" => FileType::Directory, DevBlockInode,
    "char" => FileType::Directory, DevCharInode,
}

static_dir! {
    FirmwareInode,
    "firmware",
}

static_dir! {
    CgroupInode,
    "fs/cgroup",
}

static_dir! {
    FsInode,
    "fs",
    "cgroup" => FileType::Directory, CgroupInode,
}

static_dir! {
    KernelInode,
    "kernel",
}

#[derive(Clone)]
struct RootInode {
    id: InodeId,
    attr: FileAttr,
    block_provider: Arc<dyn SysfsBlockProvider>,
    class_provider: Arc<dyn SysfsClassProvider>,
    devices_provider: Arc<dyn SysfsClassProvider>,
    bus_provider: Arc<dyn SysfsClassProvider>,
    module_provider: Arc<dyn SysfsClassProvider>,
}

impl RootInode {
    fn new(
        id: InodeId,
        block_provider: Arc<dyn SysfsBlockProvider>,
        class_provider: Arc<dyn SysfsClassProvider>,
        devices_provider: Arc<dyn SysfsClassProvider>,
        bus_provider: Arc<dyn SysfsClassProvider>,
        module_provider: Arc<dyn SysfsClassProvider>,
    ) -> Self {
        Self {
            id,
            attr: FileAttr {
                id,
                file_type: FileType::Directory,
                permissions: FilePermissions::from_bits_retain(0o555),
                ..FileAttr::default()
            },
            block_provider,
            class_provider,
            devices_provider,
            bus_provider,
            module_provider,
        }
    }
}

#[async_trait]
impl Inode for RootInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let inode_id = InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&["", name]));
        let root_arc = Arc::new(self.clone());
        match name {
            "." | ".." => Ok(root_arc),
            "block" => Ok(Arc::new(BlockInode::new(
                inode_id,
                Arc::clone(&self.block_provider),
                root_arc,
            ))),
            "bus" => Ok(Arc::new(ClassDirInode {
                id: inode_id,
                root_name: "bus",
                path: Vec::new(),
                provider: Arc::clone(&self.bus_provider),
                root: root_arc,
            })),
            "class" => Ok(Arc::new(ClassDirInode {
                id: inode_id,
                root_name: "class",
                path: Vec::new(),
                provider: Arc::clone(&self.class_provider),
                root: root_arc,
            })),
            "dev" => Ok(Arc::new(DevInode::new(inode_id, root_arc))),
            "devices" => Ok(Arc::new(ClassDirInode {
                id: inode_id,
                root_name: "devices",
                path: Vec::new(),
                provider: Arc::clone(&self.devices_provider),
                root: root_arc,
            })),
            "firmware" => Ok(Arc::new(FirmwareInode::new(inode_id, root_arc))),
            "fs" => Ok(Arc::new(FsInode::new(inode_id, root_arc))),
            "kernel" => Ok(Arc::new(KernelInode::new(inode_id, root_arc))),
            "module" => Ok(Arc::new(ClassDirInode {
                id: inode_id,
                root_name: "module",
                path: Vec::new(),
                provider: Arc::clone(&self.module_provider),
                root: root_arc,
            })),
            _ => Err(KernelError::Fs(FsError::NotFound)),
        }
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let mut entries = Vec::with_capacity(9);
        for name in [
            "block", "bus", "class", "dev", "devices", "firmware", "fs", "kernel", "module",
        ] {
            entries.push(Dirent {
                id: InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&["", name])),
                name: name.to_string(),
                offset: (entries.len() + 1) as u64,
                file_type: FileType::Directory,
            });
        }
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// Static virtual `sysfs` filesystem instance.
pub struct SysFs {
    root: Arc<RootInode>,
}

impl SysFs {
    /// Creates a new [`SysFs`] with empty dynamic subtrees.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::with_providers(Arc::new(EmptyBlockProvider), Arc::new(EmptyClassProvider))
    }

    /// Creates a new [`SysFs`] whose `/sys/block/` subtree is backed by `provider`.
    #[must_use]
    pub fn with_block_provider(provider: Arc<dyn SysfsBlockProvider>) -> Arc<Self> {
        Self::with_providers(provider, Arc::new(EmptyClassProvider))
    }

    /// Creates a new [`SysFs`] backed by block and class providers.
    #[must_use]
    pub fn with_providers(
        block_provider: Arc<dyn SysfsBlockProvider>,
        class_provider: Arc<dyn SysfsClassProvider>,
    ) -> Arc<Self> {
        Self::with_all_providers(
            block_provider,
            class_provider,
            Arc::new(EmptyClassProvider),
            Arc::new(EmptyClassProvider),
        )
    }

    /// Creates a new [`SysFs`] backed by block, class, devices, and bus providers.
    #[must_use]
    pub fn with_all_providers(
        block_provider: Arc<dyn SysfsBlockProvider>,
        class_provider: Arc<dyn SysfsClassProvider>,
        devices_provider: Arc<dyn SysfsClassProvider>,
        bus_provider: Arc<dyn SysfsClassProvider>,
    ) -> Arc<Self> {
        Self::with_all_providers_and_module(
            block_provider,
            class_provider,
            devices_provider,
            bus_provider,
            Arc::new(EmptyClassProvider),
        )
    }

    /// Creates a new [`SysFs`] backed by block, class, devices, bus, and module providers.
    #[must_use]
    pub fn with_all_providers_and_module(
        block_provider: Arc<dyn SysfsBlockProvider>,
        class_provider: Arc<dyn SysfsClassProvider>,
        devices_provider: Arc<dyn SysfsClassProvider>,
        bus_provider: Arc<dyn SysfsClassProvider>,
        module_provider: Arc<dyn SysfsClassProvider>,
    ) -> Arc<Self> {
        Self::with_all_providers_and_pci(
            block_provider,
            class_provider,
            devices_provider,
            bus_provider,
            module_provider,
            Arc::new(EmptyPciProvider),
        )
    }

    /// Creates a new [`SysFs`] backed by block, class, devices, bus, module, and PCI providers.
    #[must_use]
    pub fn with_all_providers_and_pci(
        block_provider: Arc<dyn SysfsBlockProvider>,
        class_provider: Arc<dyn SysfsClassProvider>,
        devices_provider: Arc<dyn SysfsClassProvider>,
        bus_provider: Arc<dyn SysfsClassProvider>,
        module_provider: Arc<dyn SysfsClassProvider>,
        pci_provider: Arc<dyn SysfsPciProvider>,
    ) -> Arc<Self> {
        let merged_class: Arc<dyn SysfsClassProvider> = Arc::new(SkeletonMergedClassProvider {
            inner: class_provider,
        });
        let merged_bus: Arc<dyn SysfsClassProvider> = Arc::new(PciMergedBusProvider {
            inner: bus_provider,
            pci: pci_provider,
        });
        Arc::new(Self {
            root: Arc::new(RootInode::new(
                InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&[])),
                block_provider,
                merged_class,
                devices_provider,
                merged_bus,
                module_provider,
            )),
        })
    }
}

#[async_trait]
impl Filesystem for SysFs {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(self.root.clone())
    }

    fn id(&self) -> u64 {
        SYSFS_ID
    }

    fn magic(&self) -> u64 {
        SYSFS_MAGIC
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sysfs_root_and_nested_lookups() {
        let fs = SysFs::new();
        assert_eq!(fs.id(), SYSFS_ID);
        assert_eq!(fs.magic(), SYSFS_MAGIC);
        let root = fs.root_inode().await.expect("root");
        let dev = root.lookup("dev").await.expect("dev");
        assert!(dev.lookup("block").await.is_ok());
        assert!(dev.lookup("char").await.is_ok());
        assert!(dev.lookup("missing").await.is_err());

        let fs_dir = root.lookup("fs").await.expect("fs");
        assert!(fs_dir.lookup("cgroup").await.is_ok());
        assert!(root.lookup("devices").await.is_ok());
        assert!(root.lookup("firmware").await.is_ok());
        assert!(root.lookup("kernel").await.is_ok());
    }

    #[tokio::test]
    async fn sysfs_readdir_and_deterministic_ids() {
        let fs = SysFs::new();
        let root = fs.root_inode().await.expect("root");
        let mut s = root.readdir(0).await.expect("readdir");
        let mut names = Vec::new();
        while let Some(d) = s.next_entry().await.expect("entry") {
            names.push(d.name);
        }
        assert_eq!(
            names,
            alloc::vec![
                "block", "bus", "class", "dev", "devices", "firmware", "fs", "kernel", "module"
            ]
        );
        assert_eq!(
            get_inode_id(&["dev", "char"]),
            get_inode_id(&["dev", "char"])
        );
        assert_ne!(
            get_inode_id(&["dev", "char"]),
            get_inode_id(&["dev", "block"])
        );
    }

    struct MockAttr {
        mode: u16,
        value: alloc::sync::Arc<std::sync::Mutex<String>>,
    }

    impl SysfsAttrOps for MockAttr {
        fn mode(&self) -> u16 {
            self.mode
        }

        fn read(&self) -> Result<String> {
            Ok(self.value.lock().expect("lock").clone())
        }

        fn write(&self, raw: &str) -> Result<()> {
            if raw.trim() == "bad" {
                return Err(KernelError::InvalidValue);
            }
            *self.value.lock().expect("lock") = raw.to_string();
            Ok(())
        }
    }

    struct MockBlockProvider {
        disksize: Arc<MockAttr>,
        mm_stat: Arc<MockAttr>,
        reset: Arc<MockAttr>,
    }

    impl SysfsBlockProvider for MockBlockProvider {
        fn devices(&self) -> Vec<String> {
            alloc::vec!["zram0".to_string()]
        }

        fn attrs(&self, dev: &str) -> Option<Vec<String>> {
            (dev == "zram0").then(|| {
                alloc::vec![
                    "disksize".to_string(),
                    "mm_stat".to_string(),
                    "reset".to_string(),
                ]
            })
        }

        fn lookup_attr(&self, dev: &str, attr: &str) -> Option<Arc<dyn SysfsAttrOps>> {
            if dev != "zram0" {
                return None;
            }
            match attr {
                "disksize" => Some(self.disksize.clone()),
                "mm_stat" => Some(self.mm_stat.clone()),
                "reset" => Some(self.reset.clone()),
                _ => None,
            }
        }
    }

    #[tokio::test]
    async fn sysfs_block_zram0_lookup_read_write_and_mode_enforcement() {
        let provider = Arc::new(MockBlockProvider {
            disksize: Arc::new(MockAttr {
                mode: 0o644,
                value: Arc::new(std::sync::Mutex::new("16777216\n".to_string())),
            }),
            mm_stat: Arc::new(MockAttr {
                mode: 0o444,
                value: Arc::new(std::sync::Mutex::new(
                    "0 0 0 4194304 0 0 0 0 0\n".to_string(),
                )),
            }),
            reset: Arc::new(MockAttr {
                mode: 0o200,
                value: Arc::new(std::sync::Mutex::new(String::new())),
            }),
        });
        let fs = SysFs::with_block_provider(provider);
        let root = fs.root_inode().await.expect("root");
        let block = root.lookup("block").await.expect("block");
        let zram0 = block.lookup("zram0").await.expect("zram0");
        assert_eq!(root.lookup(".").await.expect("root .").id(), root.id());
        assert_eq!(root.lookup("..").await.expect("root ..").id(), root.id());
        assert_eq!(block.lookup(".").await.expect("block .").id(), block.id());
        assert_eq!(block.lookup("..").await.expect("block ..").id(), root.id());
        assert_eq!(zram0.lookup(".").await.expect("zram0 .").id(), zram0.id());
        assert_eq!(zram0.lookup("..").await.expect("zram0 ..").id(), block.id());
        assert!(block.lookup("missing").await.is_err());

        let mut dir_names = Vec::new();
        let mut ds = zram0.readdir(0).await.expect("readdir zram0");
        while let Some(d) = ds.next_entry().await.expect("entry") {
            dir_names.push(d.name);
        }
        assert_eq!(dir_names, alloc::vec!["disksize", "mm_stat", "reset"]);

        // Read/write attribute round-trip, offset slice, EOF, invalid UTF-8, and error propagation.
        let disksize = zram0.lookup("disksize").await.expect("disksize");
        assert_eq!(
            disksize.getattr().await.expect("attr").permissions.bits(),
            0o644
        );
        let mut buf = [0u8; 64];
        let n = disksize.read_at(0, &mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"16777216\n");
        assert_eq!(disksize.read_at(n as u64, &mut buf).await, Ok(0));
        assert_eq!(
            disksize.write_at(1, b"4096").await,
            Err(KernelError::InvalidValue)
        );
        assert_eq!(
            disksize.write_at(0, &[0xFF]).await,
            Err(KernelError::InvalidValue)
        );
        assert_eq!(
            disksize.write_at(0, b"bad").await,
            Err(KernelError::InvalidValue)
        );
        assert_eq!(disksize.truncate(0).await, Ok(()));
        assert_eq!(disksize.write_at(0, b"65536\n").await, Ok(6));
        let n2 = disksize.read_at(0, &mut buf).await.expect("read updated");
        assert_eq!(&buf[..n2], b"65536\n");

        // Read-only attribute refuses writes and truncate.
        let mm_stat = zram0.lookup("mm_stat").await.expect("mm_stat");
        assert_eq!(
            mm_stat.getattr().await.expect("attr").permissions.bits(),
            0o444
        );
        assert_eq!(
            mm_stat.truncate(0).await,
            Err(KernelError::Fs(FsError::ReadOnlyFilesystem))
        );
        assert_eq!(
            mm_stat.write_at(0, b"0").await,
            Err(KernelError::Fs(FsError::ReadOnlyFilesystem))
        );

        // Write-only attribute refuses reads but ignores truncate (O_TRUNC).
        let reset = zram0.lookup("reset").await.expect("reset");
        assert_eq!(
            reset.getattr().await.expect("attr").permissions.bits(),
            0o200
        );
        assert_eq!(
            reset.read_at(0, &mut buf).await,
            Err(KernelError::Fs(FsError::PermissionDenied))
        );
        assert_eq!(reset.truncate(0).await, Ok(()));
        assert_eq!(reset.write_at(0, b"1\n").await, Ok(2));
    }

    struct MockTreeProvider {
        prefix: &'static [&'static str],
        attr_name: &'static str,
        attr: Arc<MockAttr>,
    }

    impl SysfsClassProvider for MockTreeProvider {
        fn children(&self, path: &[String]) -> Option<Vec<(String, SysfsClassEntryKind)>> {
            if path.len() < self.prefix.len() {
                if path
                    .iter()
                    .map(String::as_str)
                    .eq(self.prefix[..path.len()].iter().copied())
                {
                    return Some(alloc::vec![(
                        self.prefix[path.len()].to_string(),
                        SysfsClassEntryKind::Dir,
                    )]);
                }
                return None;
            }
            if path
                .iter()
                .map(String::as_str)
                .eq(self.prefix.iter().copied())
            {
                return Some(alloc::vec![(
                    self.attr_name.to_string(),
                    SysfsClassEntryKind::Attr,
                )]);
            }
            None
        }

        fn lookup_attr(&self, path: &[String]) -> Option<Arc<dyn SysfsAttrOps>> {
            if path.len() == self.prefix.len() + 1
                && path[..self.prefix.len()]
                    .iter()
                    .map(String::as_str)
                    .eq(self.prefix.iter().copied())
                && path[self.prefix.len()] == self.attr_name
            {
                let attr: Arc<dyn SysfsAttrOps> = self.attr.clone();
                Some(attr)
            } else {
                None
            }
        }
    }

    #[tokio::test]
    async fn sysfs_devices_and_bus_providers_lookup_read_write() {
        let devices = Arc::new(MockTreeProvider {
            prefix: &["system", "cpu", "cpu0", "cpufreq"],
            attr_name: "scaling_governor",
            attr: Arc::new(MockAttr {
                mode: 0o644,
                value: Arc::new(std::sync::Mutex::new("schedutil\n".to_string())),
            }),
        });
        let bus = Arc::new(MockTreeProvider {
            prefix: &["platform", "drivers", "amd_x3d_vcache", "AMDI0101:00"],
            attr_name: "amd_x3d_mode",
            attr: Arc::new(MockAttr {
                mode: 0o644,
                value: Arc::new(std::sync::Mutex::new("frequency\n".to_string())),
            }),
        });
        let fs = SysFs::with_all_providers(
            Arc::new(EmptyBlockProvider),
            Arc::new(EmptyClassProvider),
            devices,
            bus,
        );
        let root = fs.root_inode().await.expect("root");

        let gov = root
            .lookup("devices")
            .await
            .expect("devices")
            .lookup("system")
            .await
            .expect("system")
            .lookup("cpu")
            .await
            .expect("cpu")
            .lookup("cpu0")
            .await
            .expect("cpu0")
            .lookup("cpufreq")
            .await
            .expect("cpufreq")
            .lookup("scaling_governor")
            .await
            .expect("scaling_governor");
        let mut buf = [0u8; 64];
        let n = gov.read_at(0, &mut buf).await.expect("read gov");
        assert_eq!(&buf[..n], b"schedutil\n");
        gov.write_at(0, b"performance\n").await.expect("write gov");
        let n2 = gov.read_at(0, &mut buf).await.expect("read gov 2");
        assert_eq!(&buf[..n2], b"performance\n");

        let x3d = root
            .lookup("bus")
            .await
            .expect("bus")
            .lookup("platform")
            .await
            .expect("platform")
            .lookup("drivers")
            .await
            .expect("drivers")
            .lookup("amd_x3d_vcache")
            .await
            .expect("amd_x3d_vcache")
            .lookup("AMDI0101:00")
            .await
            .expect("AMDI0101:00")
            .lookup("amd_x3d_mode")
            .await
            .expect("amd_x3d_mode");
        let n3 = x3d.read_at(0, &mut buf).await.expect("read x3d");
        assert_eq!(&buf[..n3], b"frequency\n");
        x3d.write_at(0, b"cache\n").await.expect("write x3d");
        let n4 = x3d.read_at(0, &mut buf).await.expect("read x3d 2");
        assert_eq!(&buf[..n4], b"cache\n");
    }

    #[test]
    fn sysfs_name_validation_rejects_traversal_and_control_bytes() {
        assert!(validate_sysfs_name("scaling_governor").is_ok());
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b", "a\nb"] {
            assert!(validate_sysfs_name(bad).is_err(), "bad={bad:?}");
        }
        let long = "a".repeat(MAX_SYSFS_NAME_LEN + 1);
        assert!(validate_sysfs_name(&long).is_err());
    }

    #[tokio::test]
    async fn sysfs_module_provider_exposes_nested_param() {
        struct NestedAttr;
        impl SysfsAttrOps for NestedAttr {
            fn mode(&self) -> u16 {
                0o444
            }
            fn read(&self) -> Result<String> {
                Ok(String::from("Y\n"))
            }
        }
        struct TestModuleProvider;
        impl SysfsClassProvider for TestModuleProvider {
            fn children(&self, path: &[String]) -> Option<Vec<(String, SysfsClassEntryKind)>> {
                match path {
                    [] => Some(alloc::vec![(
                        String::from("kvm_amd"),
                        SysfsClassEntryKind::Dir
                    )]),
                    [a] if a == "kvm_amd" => Some(alloc::vec![(
                        String::from("parameters"),
                        SysfsClassEntryKind::Dir
                    )]),
                    [a, b] if a == "kvm_amd" && b == "parameters" => Some(alloc::vec![(
                        String::from("nested"),
                        SysfsClassEntryKind::Attr
                    )]),
                    _ => None,
                }
            }
            fn lookup_attr(&self, path: &[String]) -> Option<Arc<dyn SysfsAttrOps>> {
                if path == ["kvm_amd", "parameters", "nested"] {
                    Some(Arc::new(NestedAttr))
                } else {
                    None
                }
            }
        }
        let fs = SysFs::with_all_providers_and_module(
            Arc::new(EmptyBlockProvider),
            Arc::new(EmptyClassProvider),
            Arc::new(EmptyClassProvider),
            Arc::new(EmptyClassProvider),
            Arc::new(TestModuleProvider),
        );
        let root = fs.root_inode().await.expect("root");
        let nested = root
            .lookup("module")
            .await
            .expect("module")
            .lookup("kvm_amd")
            .await
            .expect("kvm_amd")
            .lookup("parameters")
            .await
            .expect("parameters")
            .lookup("nested")
            .await
            .expect("nested");
        let mut buf = [0u8; 8];
        let n = nested.read_at(0, &mut buf).await.expect("read nested");
        assert_eq!(&buf[..n], b"Y\n");
    }

    #[tokio::test]
    async fn static_sysfs_dirs_have_0555_mode_and_dot_dotdot() {
        let fs = SysFs::new();
        let root = fs.root_inode().await.expect("root");
        for name in [
            "block", "bus", "class", "dev", "devices", "firmware", "fs", "kernel", "module",
        ] {
            let dir = root.lookup(name).await.expect("top-level dir");
            assert_eq!(
                dir.getattr().await.expect("attr").permissions.bits(),
                SYSFS_DIR_MODE,
                "bad mode on /sys/{name}"
            );
            assert_eq!(
                dir.lookup(".").await.expect(".").id(),
                dir.id(),
                "bad '.' on /sys/{name}"
            );
            assert_eq!(
                dir.lookup("..").await.expect("..").id(),
                root.id(),
                "bad '..' on /sys/{name}"
            );
        }

        let dev = root.lookup("dev").await.expect("dev");
        for sub in ["block", "char"] {
            let child = dev.lookup(sub).await.expect("dev child");
            assert_eq!(
                child.getattr().await.expect("attr").permissions.bits(),
                SYSFS_DIR_MODE
            );
            assert_eq!(child.lookup(".").await.expect(".").id(), child.id());
            assert_eq!(child.lookup("..").await.expect("..").id(), dev.id());
            assert_eq!(
                child
                    .lookup("..")
                    .await
                    .expect("..")
                    .lookup("..")
                    .await
                    .expect("../..")
                    .id(),
                root.id()
            );
        }

        let fs_dir = root.lookup("fs").await.expect("fs");
        let cgroup = fs_dir.lookup("cgroup").await.expect("cgroup");
        assert_eq!(
            cgroup.getattr().await.expect("attr").permissions.bits(),
            SYSFS_DIR_MODE
        );
        assert_eq!(cgroup.lookup(".").await.expect(".").id(), cgroup.id());
        assert_eq!(cgroup.lookup("..").await.expect("..").id(), fs_dir.id());
        assert_eq!(
            cgroup
                .lookup("..")
                .await
                .expect("..")
                .lookup("..")
                .await
                .expect("../..")
                .id(),
            root.id()
        );
        assert!(fs_dir.lookup("a/b").await.is_err());
    }

    #[tokio::test]
    async fn sysfs_pci_provider_and_class_skeletons() {
        struct MockPciProvider {
            dev: SysfsPciDevice,
        }

        impl SysfsPciProvider for MockPciProvider {
            fn devices(&self) -> Vec<String> {
                alloc::vec![self.dev.bdf.clone()]
            }

            fn attrs(&self, bdf: &str) -> Option<Vec<String>> {
                (bdf == self.dev.bdf).then(|| {
                    alloc::vec![
                        String::from("class"),
                        String::from("device"),
                        String::from("subsystem_device"),
                        String::from("subsystem_vendor"),
                        String::from("uevent"),
                        String::from("vendor"),
                    ]
                })
            }

            fn lookup_attr(&self, bdf: &str, attr: &str) -> Option<Arc<dyn SysfsAttrOps>> {
                if bdf != self.dev.bdf {
                    return None;
                }
                for (name, val) in pci_device_sysfs_attrs(&self.dev) {
                    if name == attr {
                        return Some(Arc::new(StaticSysfsAttr::read_only(val)));
                    }
                }
                None
            }
        }

        assert!(is_valid_pci_bdf("0000:00:01.0"));
        assert!(is_valid_pci_bdf("0000:0a:1f.7"));
        for bad in [
            "",
            "0000:00:01.8",
            "000:00:01.0",
            "../00:01.0",
            "0000-00-01.0",
        ] {
            assert!(!is_valid_pci_bdf(bad), "expected reject for {bad:?}");
        }

        let pci = Arc::new(MockPciProvider {
            dev: SysfsPciDevice {
                bdf: String::from("0000:00:01.0"),
                vendor: 0x1af4,
                device: 0x1041,
                class: 0x020000,
                subsystem_vendor: 0x1af4,
                subsystem_device: 0x0001,
                driver: Some(String::from("virtio-pci")),
            },
        });
        let fs = SysFs::with_all_providers_and_pci(
            Arc::new(EmptyBlockProvider),
            Arc::new(EmptyClassProvider),
            Arc::new(EmptyClassProvider),
            Arc::new(EmptyClassProvider),
            Arc::new(EmptyClassProvider),
            pci,
        );
        let root = fs.root_inode().await.expect("root");

        // /sys/class/drm and /sys/class/sound skeletons exist with 0o555 and dot/dotdot.
        let class = root.lookup("class").await.expect("class");
        for skel in ["drm", "sound"] {
            let dir = class.lookup(skel).await.expect("skeleton dir");
            assert_eq!(
                dir.getattr().await.expect("attr").permissions.bits(),
                SYSFS_DIR_MODE
            );
            assert_eq!(dir.lookup(".").await.expect(".").id(), dir.id());
            assert_eq!(dir.lookup("..").await.expect("..").id(), class.id());
        }

        // /sys/bus/pci/devices/0000:00:01.0 attributes and parent traversal.
        let bus = root.lookup("bus").await.expect("bus");
        let pci_dir = bus.lookup("pci").await.expect("pci");
        let devs = pci_dir.lookup("devices").await.expect("devices");
        let fn0 = devs.lookup("0000:00:01.0").await.expect("bdf");
        assert_eq!(fn0.lookup(".").await.expect(".").id(), fn0.id());
        assert_eq!(fn0.lookup("..").await.expect("..").id(), devs.id());
        assert_eq!(devs.lookup("..").await.expect("..").id(), pci_dir.id());
        assert_eq!(pci_dir.lookup("..").await.expect("..").id(), bus.id());
        assert_eq!(bus.lookup("..").await.expect("..").id(), root.id());

        let mut buf = [0u8; 128];
        let vendor = fn0.lookup("vendor").await.expect("vendor");
        assert_eq!(
            vendor.getattr().await.expect("attr").permissions.bits(),
            0o444
        );
        let n = vendor.read_at(0, &mut buf).await.expect("read vendor");
        assert_eq!(&buf[..n], b"0x1af4\n");
        assert_eq!(
            vendor.write_at(0, b"0x0000\n").await,
            Err(KernelError::Fs(FsError::ReadOnlyFilesystem))
        );

        let uevent = fn0.lookup("uevent").await.expect("uevent");
        let nu = uevent.read_at(0, &mut buf).await.expect("read uevent");
        let utext = core::str::from_utf8(&buf[..nu]).expect("utf8");
        assert!(utext.contains("PCI_ID=1AF4:1041\n"));
        assert!(utext.contains("DRIVER=virtio-pci\n"));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_sysfs_dir_mode_is_rx_only() {
        assert!((SYSFS_DIR_MODE & 0o555) == 0o555);
        assert!((SYSFS_DIR_MODE & 0o222) == 0);
    }

    #[kani::proof]
    fn kani_validate_sysfs_name_rejects_dots_and_separators() {
        let raw: [u8; 4] = kani::any();
        if let Ok(s) = core::str::from_utf8(&raw) {
            let has_bad = raw
                .iter()
                .any(|&b| b == b'/' || b == b'\\' || b == 0 || b < 0x20 || b == 0x7f);
            let res = validate_sysfs_name(s);
            if has_bad || s.is_empty() || s == "." || s == ".." {
                assert!(res.is_err());
            } else {
                assert!(res.is_ok());
            }
        }
    }

    #[kani::proof]
    fn kani_is_valid_pci_bdf_exact() {
        let raw: [u8; 12] = kani::any();
        if let Ok(s) = core::str::from_utf8(&raw) {
            let expected = raw[0].is_ascii_hexdigit()
                && raw[1].is_ascii_hexdigit()
                && raw[2].is_ascii_hexdigit()
                && raw[3].is_ascii_hexdigit()
                && raw[4] == b':'
                && raw[5].is_ascii_hexdigit()
                && raw[6].is_ascii_hexdigit()
                && raw[7] == b':'
                && raw[8].is_ascii_hexdigit()
                && raw[9].is_ascii_hexdigit()
                && raw[10] == b'.'
                && (b'0'..=b'7').contains(&raw[11]);
            assert!(is_valid_pci_bdf(s) == expected);
        }
    }
}
