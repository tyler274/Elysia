//! Pure-safe `#![no_std]` cgroup v2 virtual filesystem (`cgroupfs`).
//!
//! Process membership queries, caller identity, and `SIGKILL` delivery are
//! injected via [`CgroupHost`] so the entire hierarchy, limit enforcement,
//! freeze propagation, and control-file surface run under host unit tests and
//! Miri Tree Borrows with zero global state.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    sync::{Arc, Weak},
    vec::Vec,
};
use async_trait::async_trait;
use core::any::Any;
use core::str;
use core::sync::atomic::{AtomicU64, Ordering};
use elysia_core::{
    CpuOps,
    error::{FsError, KernelError, Result},
};
use sync::spinlock::SpinLockIrq as SpinLock;
use vfs::{
    CGROUPFS_ID, DirStream, Dirent, FileType, Filesystem, Inode, InodeId, SimpleDirStream,
    attr::{FileAttr, FilePermissions},
};

/// Linux `CGROUP2_SUPER_MAGIC`.
pub const CGROUP2_MAGIC: u64 = 0x6367_7270;
/// Hard global nesting depth cap preventing stack exhaustion (`CWE-674`).
pub const MAX_CGROUP_DEPTH: u64 = 64;
/// Hard global descendant count cap preventing unbounded fanout (`CWE-400`).
pub const MAX_CGROUP_DESCENDANTS: u64 = 4096;
/// Maximum directory inode ID before `file_inode_id` (`id << 8`) would wrap.
const MAX_CGROUP_INODE_ID: u64 = (1u64 << 55) - 1;

/// Validates a cgroup directory component name (rejects traversal and control chars).
pub fn validate_cgroup_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > 255
        || name
            .bytes()
            .any(|b| b == b'/' || b == b'\\' || b == 0 || b < 0x20 || b == 0x7f)
    {
        return Err(FsError::InvalidInput.into());
    }
    Ok(())
}

/// Validates monotonic controller delegation (`child_mask` must be a subset of `parent_mask`).
pub const fn validate_controller_delegation(parent_mask: u32, child_mask: u32) -> Result<()> {
    if (child_mask & !parent_mask) != 0 {
        return Err(KernelError::InvalidValue);
    }
    Ok(())
}

/// Parses `cpu.max` (`"max"` or `"<quota> <period>"`), rejecting zero periods,
/// zero quotas, extra tokens, and overflow.
pub fn parse_cpu_max(text: &str) -> Result<Option<(u64, u64)>> {
    let trimmed = text.trim();
    if trimmed == "max" {
        return Ok(None);
    }
    let mut parts = trimmed.split_whitespace();
    let quota_str = parts.next().ok_or(KernelError::InvalidValue)?;
    let period_str = parts.next().ok_or(KernelError::InvalidValue)?;
    if parts.next().is_some() {
        return Err(KernelError::InvalidValue);
    }
    let quota = quota_str
        .parse::<u64>()
        .map_err(|_| KernelError::InvalidValue)?;
    let period = period_str
        .parse::<u64>()
        .map_err(|_| KernelError::InvalidValue)?;
    if quota == 0 || period == 0 {
        return Err(KernelError::InvalidValue);
    }
    Ok(Some((quota, period)))
}

/// Parses `memory.max` (`"max"` or an unsigned 64-bit byte ceiling).
pub fn parse_memory_max(text: &str) -> Result<CgroupLimit> {
    CgroupLimit::parse(text.trim())
}

const AVAILABLE_CONTROLLERS: &[&str] = &["cpu", "io", "memory", "pids"];

/// Returns the bit position assigned to a supported cgroup v2 controller name.
pub fn controller_bit(name: &str) -> Option<u32> {
    match name {
        "cpu" => Some(1 << 0),
        "io" => Some(1 << 1),
        "memory" => Some(1 << 2),
        "pids" => Some(1 << 3),
        _ => None,
    }
}

fn mask_to_controllers(mask: u32) -> BTreeSet<&'static str> {
    let mut out = BTreeSet::new();
    for &ctrl in AVAILABLE_CONTROLLERS {
        if let Some(bit) = controller_bit(ctrl)
            && (mask & bit) != 0
        {
            out.insert(ctrl);
        }
    }
    out
}

fn controllers_to_mask(set: &BTreeSet<&'static str>) -> u32 {
    let mut mask = 0u32;
    for &ctrl in set {
        if let Some(bit) = controller_bit(ctrl) {
            mask |= bit;
        }
    }
    mask
}

/// Parses and applies a `cgroup.subtree_control` write (`+cpu -io +memory +pids`),
/// enforcing monotonic delegation against `parent_mask` for non-root cgroups.
pub fn apply_subtree_control_update(
    parent_mask: u32,
    current_mask: u32,
    value: &str,
    is_root: bool,
) -> Result<u32> {
    let mut next = current_mask;
    if !value.is_empty() {
        for token in value.split_ascii_whitespace() {
            if token.len() < 2 {
                return Err(KernelError::InvalidValue);
            }
            let (op, name) = token.split_at(1);
            let bit = controller_bit(name).ok_or(KernelError::InvalidValue)?;
            match op {
                "+" => next |= bit,
                "-" => next &= !bit,
                _ => return Err(KernelError::InvalidValue),
            }
        }
    }
    if !is_root {
        validate_controller_delegation(parent_mask, next)?;
    }
    Ok(next)
}

/// Returns `true` when admitting one more thread group satisfies `limit`.
#[must_use]
pub const fn pids_admission_allowed(current_count: u64, limit: CgroupLimit) -> bool {
    match limit {
        CgroupLimit::Max => true,
        CgroupLimit::Value(max) => current_count < max,
    }
}

/// Host process-table operations consumed by [`CgroupFs`].
pub trait CgroupHost: Send + Sync + 'static {
    /// Returns the calling thread group ID (for writing `"0"` to `cgroup.procs`).
    fn current_tgid(&self) -> u32;
    /// Returns the calling thread ID (for writing `"0"` to `cgroup.threads`).
    fn current_tid(&self) -> u32;
    /// Returns `true` when thread group `tgid` currently exists.
    fn tgid_exists(&self, tgid: u32) -> bool;
    /// Returns the owning thread group ID for thread `tid`, if alive.
    fn task_tgid(&self, tid: u32) -> Option<u32>;
    /// Returns all live thread IDs belonging to thread group `tgid`.
    fn tids_for_tgid(&self, tgid: u32) -> Vec<u32>;
    /// Delivers `SIGKILL` to thread group `tgid`, if still alive.
    fn kill_tgid(&self, tgid: u32);
    /// Delivers `IN_MODIFY` notifications for changed `cgroup.events` inode IDs.
    ///
    /// Invoked after all `cgroupfs` locks have been dropped.
    fn notify_events_modified(&self, _events_inode_ids: &[InodeId]) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CgroupFileKind {
    Type,
    Procs,
    Threads,
    Controllers,
    SubtreeControl,
    Events,
    MaxDescendants,
    MaxDepth,
    Stat,
    Freeze,
    Kill,
    CpuUclampMin,
    CpuUclampMax,
    PidsMax,
    PidsCurrent,
}

impl CgroupFileKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Type => "cgroup.type",
            Self::Procs => "cgroup.procs",
            Self::Threads => "cgroup.threads",
            Self::Controllers => "cgroup.controllers",
            Self::SubtreeControl => "cgroup.subtree_control",
            Self::Events => "cgroup.events",
            Self::MaxDescendants => "cgroup.max.descendants",
            Self::MaxDepth => "cgroup.max.depth",
            Self::Stat => "cgroup.stat",
            Self::Freeze => "cgroup.freeze",
            Self::Kill => "cgroup.kill",
            Self::CpuUclampMin => "cpu.uclamp.min",
            Self::CpuUclampMax => "cpu.uclamp.max",
            Self::PidsMax => "pids.max",
            Self::PidsCurrent => "pids.current",
        }
    }

    const fn all_for_root() -> &'static [Self] {
        &[
            Self::Controllers,
            Self::CpuUclampMax,
            Self::CpuUclampMin,
            Self::MaxDepth,
            Self::MaxDescendants,
            Self::PidsCurrent,
            Self::PidsMax,
            Self::Procs,
            Self::Stat,
            Self::SubtreeControl,
            Self::Threads,
        ]
    }

    const fn all_for_non_root() -> &'static [Self] {
        &[
            Self::Controllers,
            Self::CpuUclampMax,
            Self::CpuUclampMin,
            Self::Events,
            Self::Freeze,
            Self::Kill,
            Self::MaxDepth,
            Self::MaxDescendants,
            Self::PidsCurrent,
            Self::PidsMax,
            Self::Procs,
            Self::Stat,
            Self::SubtreeControl,
            Self::Threads,
            Self::Type,
        ]
    }

    const fn permissions(self) -> FilePermissions {
        match self {
            Self::Kill => FilePermissions::from_bits_retain(0o200),
            Self::Controllers | Self::Events | Self::Stat | Self::PidsCurrent => {
                FilePermissions::from_bits_retain(0o444)
            }
            Self::Type
            | Self::Procs
            | Self::Threads
            | Self::SubtreeControl
            | Self::MaxDescendants
            | Self::MaxDepth
            | Self::Freeze
            | Self::CpuUclampMin
            | Self::CpuUclampMax
            | Self::PidsMax => FilePermissions::from_bits_retain(0o644),
        }
    }
}

/// Optional numeric ceiling parsed from `cgroup.max.{depth,descendants}`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum CgroupLimit {
    /// No limit (`"max"`).
    #[default]
    Max,
    /// Inclusive upper bound.
    Value(u64),
}

impl CgroupLimit {
    /// Parses `"max"` or an unsigned 64-bit decimal integer.
    pub fn parse(value: &str) -> Result<Self> {
        if value == "max" {
            return Ok(Self::Max);
        }

        Ok(Self::Value(
            value
                .parse::<u64>()
                .map_err(|_| KernelError::InvalidValue)?,
        ))
    }

    /// Returns `true` when `value` satisfies this limit.
    #[must_use]
    pub const fn allows(self, value: u64) -> bool {
        match self {
            Self::Max => true,
            Self::Value(limit) => value <= limit,
        }
    }

    /// Formats this limit as `"max"` or its decimal value.
    #[must_use]
    pub fn as_string(self) -> String {
        match self {
            Self::Max => "max".to_string(),
            Self::Value(value) => value.to_string(),
        }
    }
}

struct CgroupNodeState {
    uid: u32,
    gid: u32,
    permissions: FilePermissions,
    file_meta: BTreeMap<u8, (u32, u32, FilePermissions)>,
    frozen: bool,
    max_descendants: CgroupLimit,
    max_depth: CgroupLimit,
    pids_max: CgroupLimit,
    subtree_control: BTreeSet<&'static str>,
    uclamp_min_scale: u32,
    uclamp_min_bps: u32,
    uclamp_max_scale: u32,
    uclamp_max_bps: u32,
}

impl Default for CgroupNodeState {
    fn default() -> Self {
        Self {
            uid: 0,
            gid: 0,
            permissions: FilePermissions::from_bits_retain(0o755),
            file_meta: BTreeMap::new(),
            frozen: false,
            max_descendants: CgroupLimit::default(),
            max_depth: CgroupLimit::default(),
            pids_max: CgroupLimit::default(),
            subtree_control: BTreeSet::new(),
            uclamp_min_scale: 0,
            uclamp_min_bps: 0,
            uclamp_max_scale: sched_policy::uclamp::SCHED_CAPACITY_SCALE,
            uclamp_max_bps: sched_policy::uclamp::UCLAMP_PERCENT_SCALE,
        }
    }
}

struct CgroupDirInode<C: CpuOps, H: CgroupHost> {
    fs: Weak<CgroupFs<C, H>>,
    id: InodeId,
    name: String,
    self_ref: Weak<CgroupDirInode<C, H>>,
    parent: SpinLock<Option<Weak<CgroupDirInode<C, H>>>, C>,
    children: SpinLock<BTreeMap<String, Arc<CgroupDirInode<C, H>>>, C>,
    state: SpinLock<CgroupNodeState, C>,
}

impl<C: CpuOps + Send + Sync + 'static, H: CgroupHost> CgroupDirInode<C, H> {
    fn new_root(fs: Weak<CgroupFs<C, H>>) -> Arc<Self> {
        Arc::new_cyclic(|weak_self| Self {
            fs,
            id: InodeId::from_fsid_and_inodeid(CGROUPFS_ID, 1),
            name: String::new(),
            self_ref: weak_self.clone(),
            parent: SpinLock::new(None),
            children: SpinLock::new(BTreeMap::new()),
            state: SpinLock::new(CgroupNodeState::default()),
        })
    }

    fn new_child(
        fs: Weak<CgroupFs<C, H>>,
        id: InodeId,
        name: String,
        parent: &Arc<CgroupDirInode<C, H>>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|weak_self| Self {
            fs,
            id,
            name,
            self_ref: weak_self.clone(),
            parent: SpinLock::new(Some(Arc::downgrade(parent))),
            children: SpinLock::new(BTreeMap::new()),
            state: SpinLock::new(CgroupNodeState::default()),
        })
    }

    fn fs_arc(&self) -> Result<Arc<CgroupFs<C, H>>> {
        self.fs.upgrade().ok_or(KernelError::Fault)
    }

    fn is_root(&self) -> bool {
        self.parent.lock_save_irq().is_none()
    }

    fn arc(&self) -> Arc<Self> {
        self.self_ref
            .upgrade()
            .expect("cgroup directory inode lost self reference")
    }

    fn path(&self) -> String {
        if self.is_root() {
            return "/".to_string();
        }

        let mut components = Vec::new();
        let mut current = Some(self.arc());
        while let Some(node) = current {
            if !node.name.is_empty() {
                components.push(node.name.clone());
            }
            current = node.parent.lock_save_irq().as_ref().and_then(Weak::upgrade);
        }
        components.reverse();

        let mut path = String::from("/");
        path.push_str(&components.join("/"));
        path
    }

    fn is_same_or_descendant_of(&self, ancestor: &Arc<CgroupDirInode<C, H>>) -> bool {
        let mut current = Some(self.arc());
        while let Some(node) = current {
            if node.id == ancestor.id {
                return true;
            }
            current = node.parent.lock_save_irq().as_ref().and_then(Weak::upgrade);
        }
        false
    }

    fn control_file_kinds(&self) -> &'static [CgroupFileKind] {
        if self.is_root() {
            CgroupFileKind::all_for_root()
        } else {
            CgroupFileKind::all_for_non_root()
        }
    }

    fn has_control_file(&self, name: &str) -> Option<CgroupFileKind> {
        self.control_file_kinds()
            .iter()
            .copied()
            .find(|kind| kind.name() == name)
    }

    fn file_inode_id(&self, kind: CgroupFileKind) -> InodeId {
        InodeId::from_fsid_and_inodeid(CGROUPFS_ID, (self.id.inode_id() << 8) | (kind as u64 + 1))
    }

    fn events_inode_id(&self) -> InodeId {
        self.file_inode_id(CgroupFileKind::Events)
    }

    fn dir_attr(&self) -> FileAttr {
        let state = self.state.lock_save_irq();
        FileAttr {
            id: self.id,
            file_type: FileType::Directory,
            permissions: state.permissions,
            uid: u64::from(state.uid).into(),
            gid: u64::from(state.gid).into(),
            ..FileAttr::default()
        }
    }
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static, H: CgroupHost> Inode for CgroupDirInode<C, H> {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(self.dir_attr())
    }

    async fn setattr(&self, attr: FileAttr) -> Result<()> {
        if attr.file_type != FileType::Directory {
            return Err(KernelError::InvalidValue);
        }
        let mut state = self.state.lock_save_irq();
        state.uid = u32::from(attr.uid);
        state.gid = u32::from(attr.gid);
        state.permissions = FilePermissions::from_bits_truncate(attr.permissions.bits() & 0o777);
        Ok(())
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        if name == "." {
            return Ok(self.arc());
        }
        if name == ".." {
            return Ok(self
                .parent
                .lock_save_irq()
                .as_ref()
                .and_then(Weak::upgrade)
                .unwrap_or_else(|| self.arc()));
        }

        if let Some(child) = self.children.lock_save_irq().get(name).cloned() {
            return Ok(child);
        }

        if let Some(kind) = self.has_control_file(name) {
            return Ok(Arc::new(CgroupControlInode::new(self.arc(), kind)));
        }

        Err(FsError::NotFound.into())
    }

    async fn create(
        &self,
        name: &str,
        file_type: FileType,
        _permissions: FilePermissions,
        _time: Option<core::time::Duration>,
    ) -> Result<Arc<dyn Inode>> {
        if file_type != FileType::Directory {
            return Err(KernelError::NotSupported);
        }

        validate_cgroup_name(name)?;

        if self.has_control_file(name).is_some() {
            return Err(FsError::AlreadyExists.into());
        }

        let this = self.arc();
        let fs = self.fs_arc()?;
        fs.check_create_constraints(&this)?;

        let mut children = self.children.lock_save_irq();
        if children.contains_key(name) {
            return Err(FsError::AlreadyExists.into());
        }

        let id = fs.alloc_inode_id()?;
        let child = CgroupDirInode::new_child(Arc::downgrade(&fs), id, name.to_string(), &this);
        children.insert(name.to_string(), child.clone());

        Ok(child)
    }

    async fn unlink(&self, name: &str) -> Result<()> {
        let fs = self.fs_arc()?;
        let mut children = self.children.lock_save_irq();
        let child = children.get(name).cloned().ok_or(FsError::NotFound)?;

        if !child.children.lock_save_irq().is_empty() {
            return Err(FsError::Busy.into());
        }

        if fs.has_live_processes_direct(&child) {
            return Err(FsError::Busy.into());
        }

        children.remove(name);
        Ok(())
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let mut entries = Vec::new();

        for kind in self.control_file_kinds() {
            entries.push(Dirent::new(
                kind.name().to_string(),
                self.file_inode_id(*kind),
                FileType::File,
                0,
            ));
        }

        for (name, child) in self.children.lock_save_irq().iter() {
            entries.push(Dirent::new(
                name.clone(),
                child.id(),
                FileType::Directory,
                0,
            ));
        }

        entries.sort_by(|left, right| left.name.cmp(&right.name));
        for (idx, entry) in entries.iter_mut().enumerate() {
            entry.offset = (idx + 1) as u64;
        }

        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct CgroupControlInode<C: CpuOps, H: CgroupHost> {
    id: InodeId,
    node: Arc<CgroupDirInode<C, H>>,
    kind: CgroupFileKind,
}

impl<C: CpuOps + Send + Sync + 'static, H: CgroupHost> CgroupControlInode<C, H> {
    fn new(node: Arc<CgroupDirInode<C, H>>, kind: CgroupFileKind) -> Self {
        Self {
            id: node.file_inode_id(kind),
            node,
            kind,
        }
    }

    fn attr(&self) -> FileAttr {
        let state = self.node.state.lock_save_irq();
        let (uid, gid, permissions) = state.file_meta.get(&(self.kind as u8)).copied().unwrap_or((
            0,
            0,
            self.kind.permissions(),
        ));
        FileAttr {
            id: self.id,
            file_type: FileType::File,
            permissions,
            uid: u64::from(uid).into(),
            gid: u64::from(gid).into(),
            ..FileAttr::default()
        }
    }

    fn read_all(&self) -> Result<Vec<u8>> {
        let fs = self.node.fs_arc()?;
        let data = match self.kind {
            CgroupFileKind::Type => {
                if self.node.is_root() {
                    return Err(FsError::NotFound.into());
                }
                b"domain\n".to_vec()
            }
            CgroupFileKind::Procs => {
                let mut out = String::new();
                for tgid in fs.direct_tgids(&self.node) {
                    out.push_str(&format!("{tgid}\n"));
                }
                out.into_bytes()
            }
            CgroupFileKind::Threads => {
                let mut out = String::new();
                for tid in fs.direct_tids(&self.node) {
                    out.push_str(&format!("{tid}\n"));
                }
                out.into_bytes()
            }
            CgroupFileKind::Controllers => {
                let mut out = AVAILABLE_CONTROLLERS.join(" ");
                out.push('\n');
                out.into_bytes()
            }
            CgroupFileKind::SubtreeControl => {
                let state = self.node.state.lock_save_irq();
                let mut out = state
                    .subtree_control
                    .iter()
                    .copied()
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push('\n');
                out.into_bytes()
            }
            CgroupFileKind::Events => {
                if self.node.is_root() {
                    return Err(FsError::NotFound.into());
                }
                format!(
                    "populated {}\nfrozen {}\n",
                    u8::from(fs.has_live_processes_recursive(&self.node)),
                    u8::from(fs.is_effectively_frozen(&self.node)),
                )
                .into_bytes()
            }
            CgroupFileKind::MaxDescendants => {
                let state = self.node.state.lock_save_irq();
                format!("{}\n", state.max_descendants.as_string()).into_bytes()
            }
            CgroupFileKind::MaxDepth => {
                let state = self.node.state.lock_save_irq();
                format!("{}\n", state.max_depth.as_string()).into_bytes()
            }
            CgroupFileKind::Stat => format!(
                "nr_descendants {}\nnr_dying_descendants 0\n",
                fs.num_descendants(&self.node),
            )
            .into_bytes(),
            CgroupFileKind::Freeze => {
                if self.node.is_root() {
                    return Err(FsError::NotFound.into());
                }
                format!("{}\n", u8::from(fs.is_effectively_frozen(&self.node))).into_bytes()
            }
            CgroupFileKind::Kill => return Err(KernelError::NotSupported),
            CgroupFileKind::CpuUclampMin => {
                let state = self.node.state.lock_save_irq();
                let mut buf = [0u8; 8];
                let n = sched_policy::uclamp::format_uclamp_percent_into(
                    state.uclamp_min_scale,
                    state.uclamp_min_bps,
                    &mut buf,
                );
                buf[..n].to_vec()
            }
            CgroupFileKind::CpuUclampMax => {
                let state = self.node.state.lock_save_irq();
                let mut buf = [0u8; 8];
                let n = sched_policy::uclamp::format_uclamp_percent_into(
                    state.uclamp_max_scale,
                    state.uclamp_max_bps,
                    &mut buf,
                );
                buf[..n].to_vec()
            }
            CgroupFileKind::PidsMax => {
                let state = self.node.state.lock_save_irq();
                format!("{}\n", state.pids_max.as_string()).into_bytes()
            }
            CgroupFileKind::PidsCurrent => {
                format!("{}\n", fs.subtree_pids_count(&self.node)).into_bytes()
            }
        };

        Ok(data)
    }

    fn parse_single_value<'a>(&self, buf: &'a [u8]) -> Result<&'a str> {
        if buf.len() > 4096 {
            return Err(KernelError::TooLarge);
        }

        str::from_utf8(buf)
            .map(str::trim)
            .map_err(|_| KernelError::InvalidValue)
    }
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static, H: CgroupHost> Inode for CgroupControlInode<C, H> {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let data = self.read_all()?;
        let start = offset as usize;
        if start >= data.len() {
            return Ok(0);
        }

        let end = usize::min(start + buf.len(), data.len());
        let slice = &data[start..end];
        buf[..slice.len()].copy_from_slice(slice);
        Ok(slice.len())
    }

    async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        if offset != 0 {
            return Err(KernelError::InvalidValue);
        }

        let value = self.parse_single_value(buf)?;
        let fs = self.node.fs_arc()?;

        match self.kind {
            CgroupFileKind::Type => {
                if self.node.is_root() {
                    return Err(FsError::NotFound.into());
                }
                match value {
                    "" | "domain" => {}
                    "threaded" => return Err(KernelError::NotSupported),
                    _ => return Err(KernelError::InvalidValue),
                }
            }
            CgroupFileKind::Procs => {
                let tgid = if value == "0" {
                    fs.host.current_tgid()
                } else {
                    value
                        .parse::<u32>()
                        .map_err(|_| KernelError::InvalidValue)?
                };
                if !fs.host.tgid_exists(tgid) {
                    return Err(FsError::NotFound.into());
                }
                fs.move_thread_group(tgid, self.node.clone())?;
            }
            CgroupFileKind::Threads => {
                let tid = if value == "0" {
                    fs.host.current_tid()
                } else {
                    value
                        .parse::<u32>()
                        .map_err(|_| KernelError::InvalidValue)?
                };
                let tgid = fs.host.task_tgid(tid).ok_or(FsError::NotFound)?;
                fs.move_thread_group(tgid, self.node.clone())?;
            }
            CgroupFileKind::SubtreeControl => {
                let is_root = self.node.is_root();
                let parent_mask = if is_root {
                    u32::MAX
                } else if let Some(parent) = self
                    .node
                    .parent
                    .lock_save_irq()
                    .as_ref()
                    .and_then(Weak::upgrade)
                {
                    controllers_to_mask(&parent.state.lock_save_irq().subtree_control)
                } else {
                    0
                };
                let mut state = self.node.state.lock_save_irq();
                let cur_mask = controllers_to_mask(&state.subtree_control);
                let next_mask =
                    apply_subtree_control_update(parent_mask, cur_mask, value, is_root)?;
                state.subtree_control = mask_to_controllers(next_mask);
            }
            CgroupFileKind::MaxDescendants => {
                self.node.state.lock_save_irq().max_descendants = CgroupLimit::parse(value)?;
            }
            CgroupFileKind::MaxDepth => {
                self.node.state.lock_save_irq().max_depth = CgroupLimit::parse(value)?;
            }
            CgroupFileKind::Freeze => {
                if self.node.is_root() {
                    return Err(FsError::NotFound.into());
                }
                let next_frozen = match value {
                    "0" => false,
                    "1" => true,
                    _ => return Err(KernelError::InvalidValue),
                };
                let affected = fs.subtree_non_root(&self.node);
                let before: Vec<bool> = affected
                    .iter()
                    .map(|node| fs.is_effectively_frozen(node))
                    .collect();
                self.node.state.lock_save_irq().frozen = next_frozen;
                let changed: Vec<InodeId> = affected
                    .iter()
                    .zip(before.iter())
                    .filter_map(|(node, &was_frozen)| {
                        (fs.is_effectively_frozen(node) != was_frozen)
                            .then_some(node.events_inode_id())
                    })
                    .collect();
                if !changed.is_empty() {
                    fs.host.notify_events_modified(&changed);
                }
            }
            CgroupFileKind::Kill => {
                if self.node.is_root() || value != "1" {
                    return Err(KernelError::InvalidValue);
                }
                let victims = fs.subtree_tgids(&self.node);
                for tgid in victims {
                    fs.host.kill_tgid(tgid);
                }
            }
            CgroupFileKind::CpuUclampMin => {
                let (scale, bps) = sched_policy::uclamp::parse_uclamp_percent(value)
                    .map_err(|_| KernelError::InvalidValue)?;
                let mut state = self.node.state.lock_save_irq();
                if scale > state.uclamp_max_scale {
                    return Err(KernelError::InvalidValue);
                }
                state.uclamp_min_scale = scale;
                state.uclamp_min_bps = bps;
            }
            CgroupFileKind::CpuUclampMax => {
                let (scale, bps) = sched_policy::uclamp::parse_uclamp_percent(value)
                    .map_err(|_| KernelError::InvalidValue)?;
                let mut state = self.node.state.lock_save_irq();
                if scale < state.uclamp_min_scale {
                    return Err(KernelError::InvalidValue);
                }
                state.uclamp_max_scale = scale;
                state.uclamp_max_bps = bps;
            }
            CgroupFileKind::PidsMax => {
                self.node.state.lock_save_irq().pids_max = CgroupLimit::parse(value)?;
            }
            CgroupFileKind::PidsCurrent => {
                return Err(KernelError::NotPermitted);
            }
            CgroupFileKind::Controllers | CgroupFileKind::Events | CgroupFileKind::Stat => {
                return Err(KernelError::NotSupported);
            }
        }

        Ok(buf.len())
    }

    async fn truncate(&self, _size: u64) -> Result<()> {
        if matches!(
            self.kind,
            CgroupFileKind::Controllers
                | CgroupFileKind::Events
                | CgroupFileKind::Stat
                | CgroupFileKind::PidsCurrent
        ) {
            return Err(KernelError::Fs(FsError::ReadOnlyFilesystem));
        }
        // In Linux cgroupfs/kernfs, O_TRUNC/truncate on writable control files is a no-op.
        Ok(())
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(self.attr())
    }

    async fn setattr(&self, attr: FileAttr) -> Result<()> {
        if attr.file_type != FileType::File {
            return Err(KernelError::InvalidValue);
        }
        let perms = FilePermissions::from_bits_truncate(attr.permissions.bits() & 0o777);
        self.node.state.lock_save_irq().file_meta.insert(
            self.kind as u8,
            (u32::from(attr.uid), u32::from(attr.gid), perms),
        );
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// cgroup v2 hierarchy filesystem parameterized over CPU locking and host process callbacks.
pub struct CgroupFs<C: CpuOps, H: CgroupHost> {
    host: H,
    root: Arc<CgroupDirInode<C, H>>,
    next_inode_id: AtomicU64,
    // Lock order: `memberships -> pending_pids -> parent -> state -> host(TG_LIST)`.
    memberships: SpinLock<BTreeMap<u32, Weak<CgroupDirInode<C, H>>>, C>,
    // Maps reserved id (`tgid` for fork/clone, `tid` for `CLONE_THREAD`) to owning `tgid`.
    pending_pids: SpinLock<BTreeMap<u32, u32>, C>,
}

/// RAII reservation guard returned by [`CgroupFs::try_reserve_tgid`] or
/// [`CgroupFs::try_reserve_thread`].
///
/// Rolls back the reserved slot on drop unless [`Self::commit`] is called.
pub struct PidsReservationGuard<C: CpuOps + Send + Sync + 'static, H: CgroupHost> {
    fs: Arc<CgroupFs<C, H>>,
    id: u32,
    remove_membership: bool,
    committed: bool,
}

impl<C: CpuOps + Send + Sync + 'static, H: CgroupHost> PidsReservationGuard<C, H> {
    /// Commits the reserved slot, leaving membership tracking active.
    pub fn commit(mut self) {
        self.committed = true;
        let _memberships = self.fs.memberships.lock_save_irq();
        self.fs.pending_pids.lock_save_irq().remove(&self.id);
    }
}

impl<C: CpuOps + Send + Sync + 'static, H: CgroupHost> Drop for PidsReservationGuard<C, H> {
    fn drop(&mut self) {
        if !self.committed {
            let mut memberships = self.fs.memberships.lock_save_irq();
            if self.remove_membership {
                memberships.remove(&self.id);
            }
            self.fs.pending_pids.lock_save_irq().remove(&self.id);
        }
    }
}

impl<C: CpuOps + Send + Sync + 'static, H: CgroupHost> CgroupFs<C, H> {
    /// Constructs a new empty cgroup v2 hierarchy backed by `host`.
    #[must_use]
    pub fn new(host: H) -> Arc<Self> {
        let mut root_slot = None;
        let fs = Arc::new_cyclic(|weak_fs| {
            let root = CgroupDirInode::new_root(weak_fs.clone());
            root_slot = Some(root.clone());
            Self {
                host,
                root,
                next_inode_id: AtomicU64::new(2),
                memberships: SpinLock::new(BTreeMap::new()),
                pending_pids: SpinLock::new(BTreeMap::new()),
            }
        });
        let _ = root_slot;
        fs
    }

    fn alloc_inode_id(&self) -> Result<InodeId> {
        let mut cur = self.next_inode_id.load(Ordering::Acquire);
        loop {
            if cur >= MAX_CGROUP_INODE_ID {
                return Err(KernelError::TooLarge);
            }
            match self.next_inode_id.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(InodeId::from_fsid_and_inodeid(CGROUPFS_ID, cur)),
                Err(actual) => cur = actual,
            }
        }
    }

    fn inherited_node(&self, parent_tgid: Option<u32>) -> Arc<CgroupDirInode<C, H>> {
        let Some(parent_id) = parent_tgid else {
            return self.root.clone();
        };

        self.memberships
            .lock_save_irq()
            .get(&parent_id)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| self.root.clone())
    }

    fn check_admission_locked(
        &self,
        start: &Arc<CgroupDirInode<C, H>>,
        memberships: &BTreeMap<u32, Weak<CgroupDirInode<C, H>>>,
        pending: &BTreeMap<u32, u32>,
    ) -> Result<()> {
        let mut current = Some(start.clone());
        while let Some(node) = current {
            let limit = node.state.lock_save_irq().pids_max;
            if limit != CgroupLimit::Max {
                let mut count = 0u64;
                for (tgid, membership) in memberships.iter() {
                    let Some(m) = membership.upgrade() else {
                        continue;
                    };
                    if !m.is_same_or_descendant_of(&node) {
                        continue;
                    }
                    let live_tids = self.host.tids_for_tgid(*tgid);
                    let live_count = if !live_tids.is_empty() {
                        live_tids.len() as u64
                    } else if self.host.tgid_exists(*tgid) {
                        1
                    } else {
                        0
                    };
                    count = count.saturating_add(live_count);
                }
                for (&pending_id, &owner_tgid) in pending.iter() {
                    let owner_node = memberships
                        .get(&owner_tgid)
                        .and_then(Weak::upgrade)
                        .unwrap_or_else(|| self.root.clone());
                    if !owner_node.is_same_or_descendant_of(&node) {
                        continue;
                    }
                    let already_live = if pending_id == owner_tgid {
                        self.host.tgid_exists(pending_id)
                    } else {
                        self.host.tids_for_tgid(owner_tgid).contains(&pending_id)
                    };
                    if !already_live {
                        count = count.saturating_add(1);
                    }
                }
                if !pids_admission_allowed(count, limit) {
                    return Err(KernelError::TryAgain);
                }
            }
            current = node.parent.lock_save_irq().as_ref().and_then(Weak::upgrade);
        }
        Ok(())
    }

    /// Checks every ancestor's `pids.max` limit before admitting a new thread
    /// group inherited from `parent_tgid`. Returns [`KernelError::TryAgain`]
    /// (`EAGAIN`) when any ancestor is already at or above its configured cap.
    pub fn check_pids_admission(&self, parent_tgid: Option<u32>) -> Result<()> {
        let memberships = self.memberships.lock_save_irq();
        let pending = self.pending_pids.lock_save_irq();
        let start = parent_tgid
            .and_then(|pid| memberships.get(&pid).and_then(Weak::upgrade))
            .unwrap_or_else(|| self.root.clone());
        self.check_admission_locked(&start, &memberships, &pending)
    }

    /// Atomically checks every ancestor's `pids.max` limit and reserves `tgid`
    /// under a single `memberships` lock hold, eliminating the check-then-insert
    /// TOCTOU race across concurrent `clone()` calls.
    pub fn try_reserve_tgid(
        self: &Arc<Self>,
        tgid: u32,
        parent_tgid: Option<u32>,
    ) -> Result<PidsReservationGuard<C, H>> {
        let mut memberships = self.memberships.lock_save_irq();
        let mut pending = self.pending_pids.lock_save_irq();
        let start = parent_tgid
            .and_then(|pid| memberships.get(&pid).and_then(Weak::upgrade))
            .unwrap_or_else(|| self.root.clone());
        self.check_admission_locked(&start, &memberships, &pending)?;
        memberships.insert(tgid, Arc::downgrade(&start));
        pending.insert(tgid, tgid);
        drop(pending);
        drop(memberships);
        Ok(PidsReservationGuard {
            fs: Arc::clone(self),
            id: tgid,
            remove_membership: true,
            committed: false,
        })
    }

    /// Atomically checks every ancestor's `pids.max` limit and reserves a new
    /// `CLONE_THREAD` task `tid` inside existing thread group `tgid`.
    pub fn try_reserve_thread(
        self: &Arc<Self>,
        tid: u32,
        tgid: u32,
    ) -> Result<PidsReservationGuard<C, H>> {
        let memberships = self.memberships.lock_save_irq();
        let mut pending = self.pending_pids.lock_save_irq();
        let start = memberships
            .get(&tgid)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| self.root.clone());
        self.check_admission_locked(&start, &memberships, &pending)?;
        pending.insert(tid, tgid);
        drop(pending);
        drop(memberships);
        Ok(PidsReservationGuard {
            fs: Arc::clone(self),
            id: tid,
            remove_membership: false,
            committed: false,
        })
    }

    /// Registers thread group `tgid`, inheriting its parent's cgroup (or root).
    pub fn register_tgid(&self, tgid: u32, parent_tgid: Option<u32>) {
        let node = self.inherited_node(parent_tgid);
        let chain = self.non_root_chain(&node);
        let candidates: Vec<InodeId> = chain
            .iter()
            .filter(|n| !self.has_live_processes_recursive_excluding(n, tgid))
            .map(|n| n.events_inode_id())
            .collect();
        self.memberships
            .lock_save_irq()
            .insert(tgid, Arc::downgrade(&node));
        if !candidates.is_empty() && self.host.tgid_exists(tgid) {
            self.host.notify_events_modified(&candidates);
        }
    }

    /// Removes thread group `tgid` from membership tracking.
    pub fn unregister_tgid(&self, tgid: u32) {
        let old_node = {
            let mut memberships = self.memberships.lock_save_irq();
            let removed = memberships.remove(&tgid).and_then(|w| w.upgrade());
            self.pending_pids
                .lock_save_irq()
                .retain(|_, owner| *owner != tgid);
            removed
        };
        if let Some(node) = old_node {
            let chain = self.non_root_chain(&node);
            let changed: Vec<InodeId> = chain
                .iter()
                .filter(|n| !self.has_live_processes_recursive(n))
                .map(|n| n.events_inode_id())
                .collect();
            if !changed.is_empty() {
                self.host.notify_events_modified(&changed);
            }
        }
    }

    fn move_thread_group(&self, tgid: u32, destination: Arc<CgroupDirInode<C, H>>) -> Result<()> {
        if !self.host.tgid_exists(tgid) {
            return Err(FsError::NotFound.into());
        }

        let old_node = self
            .memberships
            .lock_save_irq()
            .get(&tgid)
            .and_then(Weak::upgrade);
        if old_node
            .as_ref()
            .is_some_and(|old| old.id == destination.id)
        {
            return Ok(());
        }

        let mut affected = self.non_root_chain(&destination);
        if let Some(old) = old_node {
            for node in self.non_root_chain(&old) {
                if !affected.iter().any(|existing| existing.id == node.id) {
                    affected.push(node);
                }
            }
        }
        let before = self.snapshot_populated(&affected);
        self.memberships
            .lock_save_irq()
            .insert(tgid, Arc::downgrade(&destination));
        self.notify_populated_diff(&affected, &before);
        Ok(())
    }

    fn non_root_chain(&self, start: &Arc<CgroupDirInode<C, H>>) -> Vec<Arc<CgroupDirInode<C, H>>> {
        let mut chain = Vec::new();
        let mut current = Some(start.clone());
        while let Some(node) = current {
            let parent = node.parent.lock_save_irq().as_ref().and_then(Weak::upgrade);
            if parent.is_some() {
                chain.push(node);
            }
            current = parent;
        }
        chain
    }

    fn subtree_non_root(&self, root: &Arc<CgroupDirInode<C, H>>) -> Vec<Arc<CgroupDirInode<C, H>>> {
        let mut out = Vec::new();
        let mut stack = alloc::vec![root.clone()];
        while let Some(node) = stack.pop() {
            if !node.is_root() {
                out.push(node.clone());
            }
            let children = node.children.lock_save_irq();
            for child in children.values() {
                stack.push(child.clone());
            }
        }
        out
    }

    fn snapshot_populated(&self, chain: &[Arc<CgroupDirInode<C, H>>]) -> Vec<bool> {
        chain
            .iter()
            .map(|node| self.has_live_processes_recursive(node))
            .collect()
    }

    fn notify_populated_diff(&self, chain: &[Arc<CgroupDirInode<C, H>>], before: &[bool]) {
        let changed: Vec<InodeId> = chain
            .iter()
            .zip(before.iter())
            .filter_map(|(node, &was_populated)| {
                (self.has_live_processes_recursive(node) != was_populated)
                    .then_some(node.events_inode_id())
            })
            .collect();
        if !changed.is_empty() {
            self.host.notify_events_modified(&changed);
        }
    }

    fn has_live_processes_recursive_excluding(
        &self,
        node: &Arc<CgroupDirInode<C, H>>,
        excluded_tgid: u32,
    ) -> bool {
        self.memberships
            .lock_save_irq()
            .iter()
            .any(|(tgid, membership)| {
                if *tgid == excluded_tgid {
                    return false;
                }
                let Some(member) = membership.upgrade() else {
                    return false;
                };
                member.is_same_or_descendant_of(node) && self.host.tgid_exists(*tgid)
            })
    }

    fn direct_tgids(&self, node: &Arc<CgroupDirInode<C, H>>) -> Vec<u32> {
        self.memberships
            .lock_save_irq()
            .iter()
            .filter_map(|(tgid, membership)| {
                let member = membership.upgrade()?;
                if member.id == node.id && self.host.tgid_exists(*tgid) {
                    Some(*tgid)
                } else {
                    None
                }
            })
            .collect()
    }

    fn direct_tids(&self, node: &Arc<CgroupDirInode<C, H>>) -> Vec<u32> {
        let mut tids = Vec::new();
        for tgid in self.direct_tgids(node) {
            tids.extend(self.host.tids_for_tgid(tgid));
        }
        tids
    }

    fn subtree_tgids(&self, node: &Arc<CgroupDirInode<C, H>>) -> Vec<u32> {
        self.memberships
            .lock_save_irq()
            .iter()
            .filter_map(|(tgid, membership)| {
                let member = membership.upgrade()?;
                if member.is_same_or_descendant_of(node) && self.host.tgid_exists(*tgid) {
                    Some(*tgid)
                } else {
                    None
                }
            })
            .collect()
    }

    fn subtree_pids_count(&self, node: &Arc<CgroupDirInode<C, H>>) -> u64 {
        self.subtree_tgids(node)
            .into_iter()
            .fold(0u64, |acc, tgid| {
                let n = self.host.tids_for_tgid(tgid).len() as u64;
                acc.saturating_add(n.max(1))
            })
    }

    fn has_live_processes_direct(&self, node: &Arc<CgroupDirInode<C, H>>) -> bool {
        !self.direct_tgids(node).is_empty()
    }

    fn has_live_processes_recursive(&self, node: &Arc<CgroupDirInode<C, H>>) -> bool {
        !self.subtree_tgids(node).is_empty()
    }

    fn is_effectively_frozen(&self, node: &Arc<CgroupDirInode<C, H>>) -> bool {
        let mut current = Some(node.clone());
        while let Some(group) = current {
            if group.state.lock_save_irq().frozen {
                return true;
            }
            current = group
                .parent
                .lock_save_irq()
                .as_ref()
                .and_then(Weak::upgrade);
        }
        false
    }

    fn num_descendants(&self, node: &Arc<CgroupDirInode<C, H>>) -> u64 {
        fn count<C: CpuOps + Send + Sync + 'static, H: CgroupHost>(
            node: &Arc<CgroupDirInode<C, H>>,
        ) -> u64 {
            let children = node.children.lock_save_irq();
            children.values().map(|child| 1 + count(child)).sum()
        }

        count::<C, H>(node)
    }

    fn check_create_constraints(&self, parent: &Arc<CgroupDirInode<C, H>>) -> Result<()> {
        let mut distance: u64 = 1;
        let mut current = Some(parent.clone());

        while let Some(node) = current {
            if distance > MAX_CGROUP_DEPTH {
                return Err(KernelError::InvalidValue);
            }
            let descendants = self
                .num_descendants(&node)
                .checked_add(1)
                .ok_or(KernelError::InvalidValue)?;
            if descendants > MAX_CGROUP_DESCENDANTS {
                return Err(KernelError::InvalidValue);
            }
            let state = node.state.lock_save_irq();
            if !state.max_depth.allows(distance) {
                return Err(KernelError::InvalidValue);
            }
            if !state.max_descendants.allows(descendants) {
                return Err(KernelError::InvalidValue);
            }
            drop(state);

            distance = distance.checked_add(1).ok_or(KernelError::InvalidValue)?;
            current = node.parent.lock_save_irq().as_ref().and_then(Weak::upgrade);
        }

        Ok(())
    }

    /// Returns the cgroup path for `tgid` (defaulting to `"/"`).
    #[must_use]
    pub fn path_for_tgid(&self, tgid: u32) -> String {
        self.memberships
            .lock_save_irq()
            .get(&tgid)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| self.root.clone())
            .path()
    }
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static, H: CgroupHost> Filesystem for CgroupFs<C, H> {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(self.root.clone())
    }

    fn id(&self) -> u64 {
        CGROUPFS_ID
    }

    fn magic(&self) -> u64 {
        CGROUP2_MAGIC
    }
}

#[cfg(test)]
mod tests {
    use elysia_core::test::MockCpuOps;

    use super::*;

    struct MockHost {
        state: SpinLock<MockHostState, MockCpuOps>,
    }

    struct MockHostState {
        cur_tgid: u32,
        cur_tid: u32,
        procs: BTreeMap<u32, Vec<u32>>,
        killed: Vec<u32>,
        notified: Vec<InodeId>,
    }

    impl MockHost {
        fn new() -> Self {
            let mut procs = BTreeMap::new();
            procs.insert(10, alloc::vec![10, 11]);
            procs.insert(20, alloc::vec![20]);
            Self {
                state: SpinLock::new(MockHostState {
                    cur_tgid: 10,
                    cur_tid: 11,
                    procs,
                    killed: Vec::new(),
                    notified: Vec::new(),
                }),
            }
        }

        fn take_notified(&self) -> Vec<InodeId> {
            core::mem::take(&mut self.state.lock_save_irq().notified)
        }
    }

    impl CgroupHost for Arc<MockHost> {
        fn current_tgid(&self) -> u32 {
            self.state.lock_save_irq().cur_tgid
        }

        fn current_tid(&self) -> u32 {
            self.state.lock_save_irq().cur_tid
        }

        fn tgid_exists(&self, tgid: u32) -> bool {
            self.state.lock_save_irq().procs.contains_key(&tgid)
        }

        fn task_tgid(&self, tid: u32) -> Option<u32> {
            self.state
                .lock_save_irq()
                .procs
                .iter()
                .find_map(|(tgid, tids)| tids.contains(&tid).then_some(*tgid))
        }

        fn tids_for_tgid(&self, tgid: u32) -> Vec<u32> {
            self.state
                .lock_save_irq()
                .procs
                .get(&tgid)
                .cloned()
                .unwrap_or_default()
        }

        fn kill_tgid(&self, tgid: u32) {
            self.state.lock_save_irq().killed.push(tgid);
        }

        fn notify_events_modified(&self, events_inode_ids: &[InodeId]) {
            self.state
                .lock_save_irq()
                .notified
                .extend_from_slice(events_inode_ids);
        }
    }

    async fn read_string(inode: &Arc<dyn Inode>) -> String {
        let mut buf = [0u8; 256];
        let n = inode.read_at(0, &mut buf).await.expect("read_at");
        core::str::from_utf8(&buf[..n]).expect("utf8").to_string()
    }

    #[test]
    fn limit_parsing_and_comparison() {
        assert_eq!(CgroupLimit::parse("max"), Ok(CgroupLimit::Max));
        assert!(CgroupLimit::Max.allows(u64::MAX));
        assert_eq!(CgroupLimit::Max.as_string(), "max");

        let lim = CgroupLimit::parse("3").expect("parse 3");
        assert!(lim.allows(3));
        assert!(!lim.allows(4));
        assert_eq!(lim.as_string(), "3");
        assert!(CgroupLimit::parse("-1").is_err());
        assert!(CgroupLimit::parse("nope").is_err());
    }

    #[tokio::test]
    async fn root_and_child_control_files_and_hierarchy() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(host);
        assert_eq!(fs.id(), CGROUPFS_ID);
        assert_eq!(fs.magic(), CGROUP2_MAGIC);
        let root = fs.root_inode().await.expect("root");

        // Root does not expose cgroup.freeze or cgroup.kill.
        assert!(root.lookup("cgroup.freeze").await.is_err());
        assert!(root.lookup("cgroup.kill").await.is_err());

        let child = root
            .create(
                "app",
                FileType::Directory,
                FilePermissions::from_bits_retain(0o755),
                None,
            )
            .await
            .expect("create app");
        assert!(child.lookup("cgroup.freeze").await.is_ok());
        assert!(child.lookup("cgroup.kill").await.is_ok());
        assert_eq!(
            read_string(&child.lookup("cgroup.type").await.expect("type")).await,
            "domain\n"
        );
        assert_eq!(
            read_string(&root.lookup("cgroup.stat").await.expect("stat")).await,
            "nr_descendants 1\nnr_dying_descendants 0\n"
        );
    }

    #[tokio::test]
    async fn max_depth_and_max_descendants_enforced() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(Arc::clone(&host));
        let root = fs.root_inode().await.expect("root");

        let max_depth = root.lookup("cgroup.max.depth").await.expect("max.depth");
        max_depth.write_at(0, b"1\n").await.expect("set depth 1");
        let app = root
            .create("app", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("depth 1 ok");
        assert!(
            app.create("sub", FileType::Directory, FilePermissions::empty(), None)
                .await
                .is_err()
        );

        let max_desc = root
            .lookup("cgroup.max.descendants")
            .await
            .expect("max.descendants");
        max_desc.write_at(0, b"1\n").await.expect("set desc 1");
        assert!(
            root.create("other", FileType::Directory, FilePermissions::empty(), None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn membership_inheritance_move_and_busy_unlink() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(Arc::clone(&host));
        let root = fs.root_inode().await.expect("root");
        let grp = root
            .create("work", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("create work");

        fs.register_tgid(10, None);
        assert_eq!(fs.path_for_tgid(10), "/");
        grp.lookup("cgroup.procs")
            .await
            .expect("procs")
            .write_at(0, b"0\n")
            .await
            .expect("move self");
        assert_eq!(fs.path_for_tgid(10), "/work");
        assert_eq!(
            read_string(&grp.lookup("cgroup.procs").await.expect("procs")).await,
            "10\n"
        );
        assert_eq!(
            read_string(&grp.lookup("cgroup.threads").await.expect("threads")).await,
            "10\n11\n"
        );

        fs.register_tgid(20, Some(10));
        assert_eq!(fs.path_for_tgid(20), "/work");
        assert!(root.unlink("work").await.is_err());

        fs.unregister_tgid(10);
        fs.unregister_tgid(20);
        root.unlink("work").await.expect("unlink empty");
    }

    #[tokio::test]
    async fn freeze_propagates_and_kill_targets_subtree() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(host.clone());
        let root = fs.root_inode().await.expect("root");
        let parent = root
            .create(
                "parent",
                FileType::Directory,
                FilePermissions::empty(),
                None,
            )
            .await
            .expect("parent");
        let child = parent
            .create("child", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("child");

        fs.register_tgid(10, None);
        fs.register_tgid(20, None);
        child
            .lookup("cgroup.procs")
            .await
            .expect("procs")
            .write_at(0, b"20")
            .await
            .expect("move 20");
        parent
            .lookup("cgroup.freeze")
            .await
            .expect("freeze")
            .write_at(0, b"1")
            .await
            .expect("freeze parent");

        assert_eq!(
            read_string(&child.lookup("cgroup.events").await.expect("events")).await,
            "populated 1\nfrozen 1\n"
        );
        parent
            .lookup("cgroup.kill")
            .await
            .expect("kill")
            .write_at(0, b"1")
            .await
            .expect("kill subtree");
        assert_eq!(host.state.lock_save_irq().killed, alloc::vec![20]);
    }

    #[tokio::test]
    async fn invalid_creates_and_writes_fail_closed() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(Arc::clone(&host));
        let root = fs.root_inode().await.expect("root");

        assert!(
            root.create("f", FileType::File, FilePermissions::empty(), None)
                .await
                .is_err()
        );
        assert!(
            root.create("a/b", FileType::Directory, FilePermissions::empty(), None)
                .await
                .is_err()
        );
        assert!(
            root.create(
                "cgroup.stat",
                FileType::Directory,
                FilePermissions::empty(),
                None
            )
            .await
            .is_err()
        );
        assert!(
            root.lookup("cgroup.stat")
                .await
                .expect("stat")
                .write_at(0, b"x")
                .await
                .is_err()
        );
        assert!(
            root.lookup("cgroup.subtree_control")
                .await
                .expect("sc")
                .write_at(0, b"+unknown")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn readdir_sorts_entries_and_paginates() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(Arc::clone(&host));
        let root = fs.root_inode().await.expect("root");
        root.create("zeta", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("zeta");
        let mut s = root.readdir(0).await.expect("readdir");
        let mut names = Vec::new();
        while let Some(d) = s.next_entry().await.expect("next") {
            names.push(d.name);
        }
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        assert_eq!(names.last().map(String::as_str), Some("zeta"));
    }

    #[tokio::test]
    async fn thread_move_and_type_validation() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(Arc::clone(&host));
        let root = fs.root_inode().await.expect("root");
        let grp = root
            .create("svc", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("svc");
        grp.lookup("cgroup.threads")
            .await
            .expect("threads")
            .write_at(0, b"11")
            .await
            .expect("move tid 11");
        assert_eq!(fs.path_for_tgid(10), "/svc");
        assert!(
            grp.lookup("cgroup.type")
                .await
                .expect("type")
                .write_at(0, b"threaded")
                .await
                .is_err()
        );
        grp.lookup("cgroup.type")
            .await
            .expect("type")
            .write_at(0, b"domain")
            .await
            .expect("domain ok");
    }

    #[tokio::test]
    async fn cpu_uclamp_min_max_read_write_and_bounds() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(Arc::clone(&host));
        let root = fs.root_inode().await.expect("root");
        let grp = root
            .create("rt", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("rt");

        let min_f = grp.lookup("cpu.uclamp.min").await.expect("uclamp.min");
        let max_f = grp.lookup("cpu.uclamp.max").await.expect("uclamp.max");

        assert_eq!(read_string(&min_f).await, "0.00\n");
        assert_eq!(read_string(&max_f).await, "max\n");

        max_f.write_at(0, b"75.00\n").await.expect("set max 75.00");
        assert_eq!(read_string(&max_f).await, "75.00\n");

        min_f.write_at(0, b"25.5\n").await.expect("set min 25.5");
        assert_eq!(read_string(&min_f).await, "25.50\n");

        // Reject min > max, max < min, out-of-range, and malformed strings.
        assert!(min_f.write_at(0, b"80").await.is_err());
        assert!(max_f.write_at(0, b"10").await.is_err());
        assert!(max_f.write_at(0, b"100.01").await.is_err());
        assert!(min_f.write_at(0, b"bad").await.is_err());

        // Resetting max back to "max" works and preserves min.
        max_f.write_at(0, b"max\n").await.expect("reset max");
        assert_eq!(read_string(&max_f).await, "max\n");
        assert_eq!(read_string(&min_f).await, "25.50\n");
    }

    #[tokio::test]
    async fn cgroup_hardening_names_delegation_cpu_and_memory_max() {
        assert!(validate_cgroup_name("svc.slice").is_ok());
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b", "a\nb"] {
            assert!(validate_cgroup_name(bad).is_err(), "bad={bad:?}");
        }
        assert!(validate_controller_delegation(0b111, 0b101).is_ok());
        assert!(validate_controller_delegation(0b101, 0b111).is_err());
        assert_eq!(parse_cpu_max("max\n").unwrap(), None);
        assert_eq!(
            parse_cpu_max("50000 100000\n").unwrap(),
            Some((50_000, 100_000))
        );
        assert!(parse_cpu_max("50000 0").is_err());
        assert!(parse_cpu_max("0 100000").is_err());
        assert!(parse_cpu_max("1 2 3").is_err());
        assert_eq!(parse_memory_max("max\n").unwrap(), CgroupLimit::Max);
        assert_eq!(
            parse_memory_max("1048576\n").unwrap(),
            CgroupLimit::Value(1_048_576)
        );
        assert!(parse_memory_max("-1").is_err());

        // Control chars / backslash must be rejected on directory creation.
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(Arc::clone(&host));
        let root = fs.root_inode().await.expect("root");
        assert!(
            root.create(
                "bad\nname",
                FileType::Directory,
                FilePermissions::empty(),
                None
            )
            .await
            .is_err()
        );
        assert!(
            root.create(
                "bad\\name",
                FileType::Directory,
                FilePermissions::empty(),
                None
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn pids_max_read_write_and_fork_admission() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(Arc::clone(&host));
        let root = fs.root_inode().await.expect("root");

        let mut buf = [0u8; 32];
        let ctrls = root
            .lookup("cgroup.controllers")
            .await
            .expect("controllers");
        let n = ctrls.read_at(0, &mut buf).await.expect("read controllers");
        assert_eq!(
            core::str::from_utf8(&buf[..n]).expect("utf8"),
            "cpu io memory pids\n"
        );

        let root_sc = root
            .lookup("cgroup.subtree_control")
            .await
            .expect("root subtree_control");
        root_sc
            .write_at(0, b"+cpu +io +memory +pids\n")
            .await
            .expect("enable controllers on root");
        let n = root_sc.read_at(0, &mut buf).await.expect("read root sc");
        assert_eq!(
            core::str::from_utf8(&buf[..n]).expect("utf8"),
            "cpu io memory pids\n"
        );
        root_sc
            .write_at(0, b"-io\n")
            .await
            .expect("disable io on root");

        let child = root
            .create(
                "svc.slice",
                FileType::Directory,
                FilePermissions::from_bits_retain(0o755),
                None,
            )
            .await
            .expect("child");
        let child_sc = child
            .lookup("cgroup.subtree_control")
            .await
            .expect("child sc");
        child_sc
            .write_at(0, b"+cpu +memory +pids\n")
            .await
            .expect("delegated controllers");
        assert!(child_sc.write_at(0, b"+io\n").await.is_err());

        let grp = root
            .create("svc", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("svc");
        let child = grp
            .create(
                "worker",
                FileType::Directory,
                FilePermissions::empty(),
                None,
            )
            .await
            .expect("worker");

        let pmax = grp.lookup("pids.max").await.expect("pids.max");
        let n = pmax.read_at(0, &mut buf).await.expect("read pids.max");
        assert_eq!(core::str::from_utf8(&buf[..n]).expect("utf8"), "max\n");
        assert!(pmax.write_at(0, b"-5").await.is_err());
        assert!(pmax.write_at(0, b"nope").await.is_err());
        pmax.write_at(0, b"1").await.expect("write pids.max=1");
        let n = pmax.read_at(0, &mut buf).await.expect("read pids.max");
        assert_eq!(core::str::from_utf8(&buf[..n]).expect("utf8"), "1\n");

        let pcur = grp.lookup("pids.current").await.expect("pids.current");
        assert_eq!(pcur.write_at(0, b"0").await, Err(KernelError::NotPermitted));
        assert_eq!(fs.check_pids_admission(Some(10)), Ok(()));

        child
            .lookup("cgroup.procs")
            .await
            .expect("procs")
            .write_at(0, b"10")
            .await
            .expect("move 10");
        let n = pcur.read_at(0, &mut buf).await.expect("read pids.current");
        // MockHost::new() seeds tgid 10 with 2 live threads ([10, 11]).
        assert_eq!(core::str::from_utf8(&buf[..n]).expect("utf8"), "2\n");
        assert_eq!(
            fs.check_pids_admission(Some(10)),
            Err(KernelError::TryAgain)
        );

        pmax.write_at(0, b"max").await.expect("reset max");
        assert_eq!(fs.check_pids_admission(Some(10)), Ok(()));

        // Atomic reservation closes the concurrent clone() TOCTOU race.
        pmax.write_at(0, b"3").await.expect("write pids.max=3");
        let g1 = fs
            .try_reserve_tgid(200, Some(10))
            .expect("reserve 200 (2 existing threads + 1 reserved == 3)");
        assert!(matches!(
            fs.try_reserve_tgid(201, Some(10)),
            Err(KernelError::TryAgain)
        ));
        // Uncommitted guard drop rolls back the reservation cleanly.
        drop(g1);
        let g2 = fs
            .try_reserve_tgid(202, Some(10))
            .expect("reserve after rollback");
        assert!(matches!(
            fs.try_reserve_tgid(203, Some(10)),
            Err(KernelError::TryAgain)
        ));
        host.state
            .lock_save_irq()
            .procs
            .insert(202, alloc::vec![202]);
        g2.commit();
        assert!(matches!(
            fs.try_reserve_tgid(204, Some(10)),
            Err(KernelError::TryAgain)
        ));
        fs.unregister_tgid(202);
        host.state.lock_save_irq().procs.remove(&202);
        assert!(fs.try_reserve_tgid(205, Some(10)).is_ok());
    }

    #[tokio::test]
    async fn concurrent_try_reserve_tgid_never_exceeds_pids_max() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(Arc::clone(&host));
        let root = fs.root_inode().await.expect("root");
        let pmax = root.lookup("pids.max").await.expect("pids.max");
        pmax.write_at(0, b"1").await.expect("pids.max=1");

        let mut handles = Vec::new();
        for i in 0..8u32 {
            let fs_c = Arc::clone(&fs);
            let host_c = Arc::clone(&host);
            handles.push(std::thread::spawn(move || {
                fs_c.try_reserve_tgid(500 + i, None).map(|g| {
                    host_c
                        .state
                        .lock_save_irq()
                        .procs
                        .insert(500 + i, alloc::vec![500 + i]);
                    g.commit();
                })
            }));
        }
        let mut admitted = 0usize;
        let mut rejected = 0usize;
        for h in handles {
            match h.join().expect("thread join") {
                Ok(()) => admitted += 1,
                Err(KernelError::TryAgain) => rejected += 1,
                Err(other) => panic!("unexpected err: {other:?}"),
            }
        }
        assert_eq!(admitted, 1);
        assert_eq!(rejected, 7);
    }

    #[tokio::test]
    async fn control_truncate_allows_writable_and_rejects_readonly() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(host);
        let root = fs.root_inode().await.expect("root");
        let subtree = root
            .lookup("cgroup.subtree_control")
            .await
            .expect("subtree_control");
        assert!(subtree.truncate(0).await.is_ok());
        let controllers = root
            .lookup("cgroup.controllers")
            .await
            .expect("controllers");
        assert!(matches!(
            controllers.truncate(0).await,
            Err(KernelError::Fs(FsError::ReadOnlyFilesystem))
        ));
    }

    #[tokio::test]
    async fn dot_dotdot_lookup_and_delegated_setattr() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(host);
        let root = fs.root_inode().await.expect("root");
        let user_slice = root
            .create(
                "user.slice",
                FileType::Directory,
                FilePermissions::from_bits_retain(0o755),
                None,
            )
            .await
            .expect("user.slice");
        let delegated = user_slice
            .create(
                "user-1000.slice",
                FileType::Directory,
                FilePermissions::from_bits_retain(0o755),
                None,
            )
            .await
            .expect("user-1000.slice");

        assert_eq!(root.lookup(".").await.expect("root .").id(), root.id());
        assert_eq!(root.lookup("..").await.expect("root ..").id(), root.id());
        assert_eq!(
            user_slice.lookup("..").await.expect("user.slice ..").id(),
            root.id()
        );
        assert_eq!(
            delegated.lookup(".").await.expect("delegated .").id(),
            delegated.id()
        );
        assert_eq!(
            delegated.lookup("..").await.expect("delegated ..").id(),
            user_slice.id()
        );

        let mut dir_attr = delegated.getattr().await.expect("delegated getattr");
        dir_attr.uid = 1000u64.into();
        dir_attr.gid = 100u64.into();
        dir_attr.permissions = FilePermissions::from_bits_retain(0o4750);
        delegated
            .setattr(dir_attr)
            .await
            .expect("delegated dir setattr");
        let got_dir = delegated.getattr().await.expect("delegated getattr after");
        assert_eq!(u32::from(got_dir.uid), 1000);
        assert_eq!(u32::from(got_dir.gid), 100);
        assert_eq!(got_dir.permissions.bits(), 0o750);

        let mut bad_dir = got_dir;
        bad_dir.file_type = FileType::File;
        assert_eq!(
            delegated.setattr(bad_dir).await,
            Err(KernelError::InvalidValue)
        );

        let procs = delegated
            .lookup("cgroup.procs")
            .await
            .expect("cgroup.procs");
        let mut file_attr = procs.getattr().await.expect("procs getattr");
        file_attr.uid = 1000u64.into();
        file_attr.gid = 100u64.into();
        file_attr.permissions = FilePermissions::from_bits_retain(0o2660);
        procs.setattr(file_attr).await.expect("procs setattr");
        let got_file = delegated
            .lookup("cgroup.procs")
            .await
            .expect("procs re-lookup")
            .getattr()
            .await
            .expect("procs getattr after");
        assert_eq!(u32::from(got_file.uid), 1000);
        assert_eq!(u32::from(got_file.gid), 100);
        assert_eq!(got_file.permissions.bits(), 0o660);

        let mut bad_file = got_file;
        bad_file.file_type = FileType::Directory;
        assert_eq!(
            procs.setattr(bad_file).await,
            Err(KernelError::InvalidValue)
        );
    }

    #[tokio::test]
    async fn clone_thread_try_reserve_enforces_pids_max_and_updates_pids_current() {
        let host = Arc::new(MockHost::new());
        host.state.lock_save_irq().procs.insert(10, alloc::vec![10]);
        let fs = CgroupFs::<MockCpuOps, _>::new(Arc::clone(&host));
        let root = fs.root_inode().await.expect("root");
        let grp = root
            .create("app", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("app");
        grp.lookup("cgroup.procs")
            .await
            .expect("procs")
            .write_at(0, b"10")
            .await
            .expect("move 10");
        let pmax = grp.lookup("pids.max").await.expect("pids.max");
        let pcur = grp.lookup("pids.current").await.expect("pids.current");
        pmax.write_at(0, b"2").await.expect("pids.max=2");
        assert_eq!(read_string(&pcur).await, "1\n");

        // Reserve one CLONE_THREAD task: fills cap (1 live + 1 reserved == 2).
        let g1 = fs.try_reserve_thread(11, 10).expect("reserve thread 11");
        assert!(matches!(
            fs.try_reserve_thread(12, 10),
            Err(KernelError::TryAgain)
        ));
        assert!(matches!(
            fs.try_reserve_tgid(20, Some(10)),
            Err(KernelError::TryAgain)
        ));

        // Uncommitted guard drop rolls back thread reservation without removing tgid 10.
        drop(g1);
        assert_eq!(read_string(&pcur).await, "1\n");
        let g2 = fs
            .try_reserve_thread(13, 10)
            .expect("reserve thread 13 after rollback");
        host.state
            .lock_save_irq()
            .procs
            .get_mut(&10)
            .expect("tgid 10")
            .push(13);
        g2.commit();
        assert_eq!(read_string(&pcur).await, "2\n");
        assert!(matches!(
            fs.try_reserve_thread(14, 10),
            Err(KernelError::TryAgain)
        ));
        assert!(matches!(
            fs.try_reserve_tgid(21, Some(10)),
            Err(KernelError::TryAgain)
        ));
    }

    #[tokio::test]
    async fn cgroup_events_notify_on_populated_and_frozen_transitions() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(Arc::clone(&host));
        let root = fs.root_inode().await.expect("root");
        let parent = root
            .create(
                "parent",
                FileType::Directory,
                FilePermissions::empty(),
                None,
            )
            .await
            .expect("parent");
        let child = parent
            .create("child", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("child");
        let other = parent
            .create("other", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("other");

        let parent_ev = parent
            .lookup("cgroup.events")
            .await
            .expect("parent events")
            .id();
        let child_ev = child
            .lookup("cgroup.events")
            .await
            .expect("child events")
            .id();
        let other_ev = other
            .lookup("cgroup.events")
            .await
            .expect("other events")
            .id();

        // Registering at root does not emit any cgroup.events notifications.
        fs.register_tgid(10, None);
        assert!(host.take_notified().is_empty());

        // Moving first process into child transitions populated 0 -> 1 on child and parent.
        child
            .lookup("cgroup.procs")
            .await
            .expect("child procs")
            .write_at(0, b"10")
            .await
            .expect("move 10");
        let evs = host.take_notified();
        assert_eq!(evs.len(), 2);
        assert!(evs.contains(&child_ev));
        assert!(evs.contains(&parent_ev));

        // Second process inheriting populated child emits no notification.
        fs.register_tgid(20, Some(10));
        assert!(host.take_notified().is_empty());

        // Exiting one of two processes emits no notification.
        fs.unregister_tgid(10);
        assert!(host.take_notified().is_empty());

        // Exiting last process transitions populated 1 -> 0 on child and parent.
        fs.unregister_tgid(20);
        let evs = host.take_notified();
        assert_eq!(evs.len(), 2);
        assert!(evs.contains(&child_ev));
        assert!(evs.contains(&parent_ev));

        // Moving a process into other transitions populated 0 -> 1 on other and parent.
        host.state.lock_save_irq().procs.insert(30, alloc::vec![30]);
        let guard = fs.try_reserve_tgid(30, None).expect("reserve 30");
        guard.commit();
        host.state.lock_save_irq().procs.insert(31, alloc::vec![31]);
        other
            .lookup("cgroup.procs")
            .await
            .expect("other procs")
            .write_at(0, b"31")
            .await
            .expect("move 31 to other");
        let evs = host.take_notified();
        assert_eq!(evs.len(), 2);
        assert!(evs.contains(&other_ev));
        assert!(evs.contains(&parent_ev));

        // Moving 31 from other -> child notifies only other (1->0) and child (0->1), not parent.
        child
            .lookup("cgroup.procs")
            .await
            .expect("child procs")
            .write_at(0, b"31")
            .await
            .expect("move 31 to child");
        let evs = host.take_notified();
        assert_eq!(evs.len(), 2);
        assert!(evs.contains(&other_ev));
        assert!(evs.contains(&child_ev));

        // Freeze/unfreeze propagates to affected non-root descendants only on effective change.
        let parent_freeze = parent.lookup("cgroup.freeze").await.expect("parent freeze");
        let child_freeze = child.lookup("cgroup.freeze").await.expect("child freeze");
        parent_freeze
            .write_at(0, b"1")
            .await
            .expect("freeze parent");
        let evs = host.take_notified();
        assert_eq!(evs.len(), 3);
        assert!(evs.contains(&parent_ev));
        assert!(evs.contains(&child_ev));
        assert!(evs.contains(&other_ev));

        parent_freeze
            .write_at(0, b"1")
            .await
            .expect("freeze parent noop");
        assert!(host.take_notified().is_empty());

        child_freeze
            .write_at(0, b"1")
            .await
            .expect("freeze child while parent frozen");
        assert!(host.take_notified().is_empty());

        parent_freeze
            .write_at(0, b"0")
            .await
            .expect("unfreeze parent");
        let evs = host.take_notified();
        assert_eq!(evs.len(), 2);
        assert!(evs.contains(&parent_ev));
        assert!(evs.contains(&other_ev));

        child_freeze
            .write_at(0, b"0")
            .await
            .expect("unfreeze child");
        assert_eq!(host.take_notified(), alloc::vec![child_ev]);

        // Pre-reserved tgid registered via register_tgid still fires 0 -> 1 on empty cgroup.
        let fresh = root
            .create("fresh", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("fresh");
        let fresh_ev = fresh
            .lookup("cgroup.events")
            .await
            .expect("fresh events")
            .id();
        fresh
            .lookup("cgroup.procs")
            .await
            .expect("fresh procs")
            .write_at(0, b"30")
            .await
            .expect("place 30 in fresh");
        let _ = host.take_notified();
        host.state.lock_save_irq().procs.insert(40, alloc::vec![40]);
        let g40 = fs.try_reserve_tgid(40, Some(30)).expect("reserve 40");
        g40.commit();
        fs.unregister_tgid(30);
        let _ = host.take_notified();
        // Now 40 is already mapped to fresh, and fresh has no other live process.
        fs.register_tgid(40, Some(40));
        assert_eq!(host.take_notified(), alloc::vec![fresh_ev]);
    }

    #[tokio::test]
    async fn unregister_tgid_on_exit_clears_procs_populated_pids_and_is_idempotent() {
        let host = Arc::new(MockHost::new());
        host.state.lock_save_irq().procs.insert(42, alloc::vec![42]);
        let fs = CgroupFs::<MockCpuOps, _>::new(Arc::clone(&host));
        let root = fs.root_inode().await.expect("root");
        let grp = root
            .create("svc", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("svc");
        let procs = grp.lookup("cgroup.procs").await.expect("procs");
        let pmax = grp.lookup("pids.max").await.expect("pids.max");
        let pcur = grp.lookup("pids.current").await.expect("pids.current");
        let events = grp.lookup("cgroup.events").await.expect("events");
        let ev_id = events.id();

        procs.write_at(0, b"42").await.expect("move 42");
        pmax.write_at(0, b"2").await.expect("pids.max=2");
        let g43 = fs.try_reserve_thread(43, 42).expect("reserve pending 43");
        assert!(fs.pending_pids.lock_save_irq().contains_key(&43));
        assert_eq!(read_string(&procs).await, "42\n");
        assert_eq!(read_string(&pcur).await, "1\n");
        assert!(read_string(&events).await.starts_with("populated 1\n"));
        assert_eq!(fs.path_for_tgid(42), "/svc");
        let _ = host.take_notified();

        // Simulate do_exit_group unregistering while a lingering Arc keeps tgid 42 in host.
        fs.unregister_tgid(42);
        assert_eq!(read_string(&procs).await, "");
        assert_eq!(read_string(&pcur).await, "0\n");
        assert!(read_string(&events).await.starts_with("populated 0\n"));
        assert_eq!(fs.path_for_tgid(42), "/");
        assert!(fs.pending_pids.lock_save_irq().is_empty());
        assert_eq!(host.take_notified(), alloc::vec![ev_id]);
        drop(g43);

        // Second unregister (Drop for ThreadGroup) must be a silent idempotent no-op.
        fs.unregister_tgid(42);
        assert_eq!(read_string(&procs).await, "");
        assert_eq!(read_string(&pcur).await, "0\n");
        assert!(read_string(&events).await.starts_with("populated 0\n"));
        assert!(host.take_notified().is_empty());
    }

    #[tokio::test]
    async fn unregister_tgid_keeps_populated_until_last_sibling_exits() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(Arc::clone(&host));
        let root = fs.root_inode().await.expect("root");
        let grp = root
            .create("svc", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("svc");
        let procs = grp.lookup("cgroup.procs").await.expect("procs");
        let pcur = grp.lookup("pids.current").await.expect("pids.current");
        let events = grp.lookup("cgroup.events").await.expect("events");
        let ev_id = events.id();

        procs.write_at(0, b"10").await.expect("move 10");
        procs.write_at(0, b"20").await.expect("move 20");
        assert_eq!(read_string(&pcur).await, "3\n");
        assert!(read_string(&events).await.starts_with("populated 1\n"));
        let _ = host.take_notified();

        // Both tgids remain in MockHost (lingering Arcs) while exiting one by one.
        fs.unregister_tgid(10);
        assert_eq!(read_string(&procs).await, "20\n");
        assert_eq!(read_string(&pcur).await, "1\n");
        assert!(read_string(&events).await.starts_with("populated 1\n"));
        assert!(host.take_notified().is_empty());

        fs.unregister_tgid(20);
        assert_eq!(read_string(&procs).await, "");
        assert_eq!(read_string(&pcur).await, "0\n");
        assert!(read_string(&events).await.starts_with("populated 0\n"));
        assert_eq!(host.take_notified(), alloc::vec![ev_id]);

        // Re-running unregister from Drop emits no duplicate event or underflow.
        fs.unregister_tgid(10);
        fs.unregister_tgid(20);
        assert_eq!(read_string(&pcur).await, "0\n");
        assert!(host.take_notified().is_empty());
    }
}
