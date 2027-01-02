//! Pure-safe `#![no_std]` bounded mount tree keyed by `(parent_mount_id, mountpoint_inode_key)`.
//!
//! Distinguishes stacked and bind-mounted instances that share the same
//! underlying inode (for example, bind-mounting `/` at `/run/systemd/mount-rootfs`
//! and then mounting a private `tmpfs` onto `/run/systemd/mount-rootfs/dev`
//! without shadowing `/dev`, or self-bind-mounting `/proc/sys/kernel/domainname`
//! with a distinct `mnt_id`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::{MAX_MOUNTS, MountError, MountFlags, MountSecurityTable, validate_mount_table_insert};

/// Sentinel `mnt_id` requesting all mounts in the caller's namespace (`LSMT_ROOT`).
pub const LSMT_ROOT: u64 = u64::MAX;
/// Minimum `struct mnt_id_req` byte size (`MNT_ID_REQ_SIZE_VER0`).
pub const MNT_ID_REQ_SIZE_VER0: usize = 24;
/// Extended `struct mnt_id_req` byte size with `mnt_ns_id` (`MNT_ID_REQ_SIZE_VER1`).
pub const MNT_ID_REQ_SIZE_VER1: usize = 32;
/// `listmount(2)` flag returning mount IDs in descending order.
pub const LISTMOUNT_REVERSE: u32 = 1 << 0;
/// Per-call cap on returned mount IDs to bound kernel allocation.
pub const MAX_LISTMOUNT_NR: usize = 4096;

/// Decoded Linux `struct mnt_id_req` envelope for `listmount(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MntIdReq {
    /// Caller-declared structure size in bytes.
    pub size: u32,
    /// Target mount ID, or [`LSMT_ROOT`] to list the full namespace.
    pub mnt_id: u64,
    /// Cursor mount ID (`0` starts at the first or last entry).
    pub param: u64,
    /// Optional mount namespace ID (`0` means caller's current namespace).
    pub mnt_ns_id: u64,
}

impl MntIdReq {
    /// Decodes a little-endian `struct mnt_id_req`, rejecting truncated buffers,
    /// nonzero `spare`, and unknown nonzero trailing bytes past `VER1`.
    pub fn decode_le(raw: &[u8]) -> Result<Self, MountError> {
        if raw.len() < MNT_ID_REQ_SIZE_VER0 {
            return Err(MountError::InvalidValue);
        }
        let size = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let spare = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if (size as usize) < MNT_ID_REQ_SIZE_VER0 || (size as usize) > raw.len() || spare != 0 {
            return Err(MountError::InvalidValue);
        }
        if size as usize > MNT_ID_REQ_SIZE_VER1
            && raw[MNT_ID_REQ_SIZE_VER1..size as usize]
                .iter()
                .any(|&b| b != 0)
        {
            return Err(MountError::InvalidValue);
        }
        let mnt_id = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        let param = u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let mnt_ns_id = if size as usize >= MNT_ID_REQ_SIZE_VER1 {
            u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ])
        } else {
            0
        };
        Ok(Self {
            size,
            mnt_id,
            param,
            mnt_ns_id,
        })
    }
}

/// Validates and returns the declared `struct mnt_id_req` byte length from its 24-byte prefix.
pub fn mnt_id_req_declared_len(prefix: &[u8], max_len: usize) -> Result<usize, MountError> {
    if prefix.len() < 4 {
        return Err(MountError::InvalidValue);
    }
    let declared = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) as usize;
    if declared < MNT_ID_REQ_SIZE_VER0 || declared > max_len {
        return Err(MountError::InvalidValue);
    }
    Ok(declared)
}

/// Encodes mount IDs as contiguous little-endian `u64` bytes for `listmount(2)`.
pub fn encode_mnt_ids_le(ids: &[u64]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(ids.len().saturating_mul(8));
    for id in ids {
        bytes.extend_from_slice(&id.to_le_bytes());
    }
    bytes
}

/// Display and flag metadata associated with a mount node for `mountinfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountMetaEntry {
    /// Absolute mountpoint path inside its namespace (e.g. `"/proc"`).
    pub mount_point: String,
    /// Filesystem type name (e.g. `"tmpfs"`, `"proc"`).
    pub fstype: String,
    /// Mount source string (e.g. `"none"`, `"/dev/sda"`).
    pub source: String,
    /// Backing filesystem identifier.
    pub fs_id: u64,
    /// Whether this mount is read-only (`MS_RDONLY`).
    pub read_only: bool,
    /// Whether this mount is `MS_NOEXEC`.
    pub noexec: bool,
}

impl MountMetaEntry {
    /// Builds metadata for a filesystem mount.
    #[must_use]
    pub fn new_fs(
        mount_point: &str,
        fstype: &str,
        source: &str,
        fs_id: u64,
        read_only: bool,
        noexec: bool,
    ) -> Self {
        Self {
            mount_point: String::from(mount_point),
            fstype: String::from(fstype),
            source: String::from(source),
            fs_id,
            read_only,
            noexec,
        }
    }

    /// Builds metadata for a filesystem mount, falling back to well-known paths.
    #[must_use]
    pub fn from_fs_driver(
        mount_path: Option<&str>,
        fstype: Option<&str>,
        fs_id: u64,
        noexec: bool,
    ) -> Option<Self> {
        let mp = mount_path.or_else(|| fallback_mount_point(fstype))?;
        let ft = fstype.unwrap_or("none");
        Some(Self::new_fs(mp, ft, ft, fs_id, false, noexec))
    }

    /// Builds metadata for a bind mount.
    #[must_use]
    pub fn new_bind(mount_point: &str, fs_id: u64) -> Self {
        Self::new_fs(mount_point, "bind", "bind", fs_id, false, false)
    }
}

/// Returns the default mountpoint path for well-known virtual filesystem driver names.
#[must_use]
pub fn fallback_mount_point(fstype: Option<&str>) -> Option<&'static str> {
    match fstype {
        Some("proc" | "procfs") => Some("/proc"),
        Some("sysfs") => Some("/sys"),
        Some("devtmpfs" | "devfs") => Some("/dev"),
        Some("tmpfs") => Some("/tmp"),
        _ => None,
    }
}

/// Resolves an `open_tree(2)` path argument against an optional parent directory path.
#[must_use]
pub fn resolve_open_tree_abs_path(
    raw: &str,
    base: Option<&str>,
    normalize: impl FnOnce(Option<&str>, &str) -> String,
) -> String {
    if raw.starts_with('/') {
        String::from(raw)
    } else if raw.is_empty() {
        base.map_or_else(|| String::from(raw), String::from)
    } else {
        normalize(base, raw)
    }
}

/// Classifies a `mknodat(2)` file-type mask (`mode & S_IFMT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MknodKind {
    /// Regular file (`0` or `S_IFREG`).
    Regular,
    /// FIFO or Unix socket (`S_IFIFO` or `S_IFSOCK`).
    SpecialNoop,
    /// Character or block device node (`S_IFCHR` or `S_IFBLK`).
    Device,
    /// Unsupported or invalid file type bits.
    Invalid,
}

/// Decodes Linux `mknodat(2)` `mode & S_IFMT` bits.
#[must_use]
pub const fn classify_mknod_mode(mode: u32) -> MknodKind {
    const S_IFMT: u32 = 0o170000;
    const S_IFIFO: u32 = 0o010000;
    const S_IFCHR: u32 = 0o020000;
    const S_IFBLK: u32 = 0o060000;
    const S_IFREG: u32 = 0o100000;
    const S_IFSOCK: u32 = 0o140000;
    match mode & S_IFMT {
        0 | S_IFREG => MknodKind::Regular,
        S_IFIFO | S_IFSOCK => MknodKind::SpecialNoop,
        S_IFCHR | S_IFBLK => MknodKind::Device,
        _ => MknodKind::Invalid,
    }
}

/// Rebases `path` when a subtree rooted at `old_prefix` is cloned or moved to `new_prefix`.
#[must_use]
pub fn rebase_mount_path(old_prefix: &str, new_prefix: &str, path: &str) -> String {
    let dst = if new_prefix.len() > 1 {
        new_prefix.trim_end_matches('/')
    } else {
        new_prefix
    };
    if path == old_prefix {
        return String::from(dst);
    }
    let rest = if old_prefix == "/" {
        path.strip_prefix('/')
    } else {
        let trimmed = old_prefix.trim_end_matches('/');
        path.strip_prefix(trimmed).and_then(|s| s.strip_prefix('/'))
    };
    match rest {
        Some("") => String::from(dst),
        Some(rel) => {
            let mut out = String::with_capacity(dst.len() + 1 + rel.len());
            if dst != "/" {
                out.push_str(dst);
            }
            out.push('/');
            out.push_str(rel);
            out
        }
        None => String::from(path),
    }
}

/// Well-known mount ID assigned to the initial root mount (`/`).
pub const ROOT_MOUNT_ID: u64 = 1;

/// Metadata record for one attached mount node inside a [`MountTree`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountNode {
    /// Unique nonzero mount identifier (`stx_mnt_id`).
    pub id: u64,
    /// Parent mount identifier (`0` for the root mount).
    pub parent_id: u64,
    /// `(fs_id, inode_id)` key of the mountpoint directory or file in the parent mount.
    pub mp_key: (u64, u64),
    /// `(fs_id, inode_id)` key of the target root inode mounted here.
    pub root_key: (u64, u64),
    /// Whether this node was created via `MS_BIND`.
    pub is_bind: bool,
}

/// Bounded mount hierarchy tracking parent-child edges and distinct mount IDs.
#[derive(Clone, Debug, Default)]
pub struct MountTree {
    nodes: BTreeMap<u64, MountNode>,
    edges: BTreeMap<(u64, (u64, u64)), u64>,
    next_id: u64,
}

impl MountTree {
    /// Creates an empty mount tree with IDs allocated starting at [`ROOT_MOUNT_ID`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
            next_id: ROOT_MOUNT_ID,
        }
    }

    /// Returns the number of active mount nodes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` when no mount nodes are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    fn alloc_id(&mut self) -> Result<u64, MountError> {
        let id = self.next_id;
        if id == 0 {
            return Err(MountError::MountLimitExceeded);
        }
        let next = id.checked_add(1).ok_or(MountError::MountLimitExceeded)?;
        self.next_id = next;
        Ok(id)
    }

    /// Installs or replaces the root mount node ([`ROOT_MOUNT_ID`]).
    pub fn set_root(&mut self, root_key: (u64, u64)) -> Result<u64, MountError> {
        if let Some(existing) = self.nodes.get_mut(&ROOT_MOUNT_ID) {
            existing.mp_key = root_key;
            existing.root_key = root_key;
            existing.is_bind = false;
            return Ok(ROOT_MOUNT_ID);
        }
        validate_mount_table_insert(self.nodes.len())?;
        let node = MountNode {
            id: ROOT_MOUNT_ID,
            parent_id: 0,
            mp_key: root_key,
            root_key,
            is_bind: false,
        };
        self.nodes.insert(ROOT_MOUNT_ID, node);
        if self.next_id <= ROOT_MOUNT_ID {
            self.next_id = ROOT_MOUNT_ID + 1;
        }
        Ok(ROOT_MOUNT_ID)
    }

    /// Attaches a new mount node at `(parent_id, mp_key)` targeting `root_key`.
    ///
    /// If an edge already exists at `(parent_id, mp_key)`, the previous node at
    /// that exact edge (and any unreachable descendants) is replaced with a
    /// fresh mount ID while keeping sibling mounts under other parents intact.
    pub fn attach(
        &mut self,
        parent_id: u64,
        mp_key: (u64, u64),
        root_key: (u64, u64),
        is_bind: bool,
    ) -> Result<(u64, Vec<u64>), MountError> {
        if parent_id != 0 && !self.nodes.contains_key(&parent_id) {
            return Err(MountError::InvalidValue);
        }
        let replacing = self.edges.contains_key(&(parent_id, mp_key));
        if !replacing {
            validate_mount_table_insert(self.nodes.len())?;
        }
        let id = self.alloc_id()?;
        let mut removed = Vec::new();
        if let Some(old_id) = self.edges.remove(&(parent_id, mp_key)) {
            removed = self.remove_subtree(old_id);
        }
        let node = MountNode {
            id,
            parent_id,
            mp_key,
            root_key,
            is_bind,
        };
        self.nodes.insert(id, node);
        self.edges.insert((parent_id, mp_key), id);
        Ok((id, removed))
    }

    /// Returns the child mount ID mounted at `(parent_id, mp_key)`, if any.
    #[must_use]
    pub fn child_mount(&self, parent_id: u64, mp_key: (u64, u64)) -> Option<u64> {
        self.edges.get(&(parent_id, mp_key)).copied()
    }

    /// Looks up a mount node by its mount ID.
    #[must_use]
    pub fn node(&self, id: u64) -> Option<&MountNode> {
        self.nodes.get(&id)
    }

    /// Returns `true` if `key` is the target root of any mount node in this tree.
    #[must_use]
    pub fn is_mount_root(&self, key: (u64, u64)) -> bool {
        self.nodes.values().any(|n| n.root_key == key)
    }

    /// Returns the highest (most recently attached) mount ID whose target root matches `key`.
    #[must_use]
    pub fn mount_id_for_root(&self, key: (u64, u64)) -> Option<u64> {
        self.nodes
            .values()
            .rev()
            .find(|n| n.root_key == key)
            .map(|n| n.id)
    }

    /// Returns the highest (most recently attached) mount ID whose root filesystem ID matches `fs_id`.
    #[must_use]
    pub fn mount_id_for_fs(&self, fs_id: u64) -> Option<u64> {
        self.nodes
            .values()
            .rev()
            .find(|n| n.root_key.0 == fs_id)
            .map(|n| n.id)
    }

    /// Iterates over all mountpoint inode keys present in this tree.
    pub fn mp_keys(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.nodes.values().map(|n| n.mp_key)
    }

    /// Iterates over all registered mount nodes.
    pub fn nodes(&self) -> impl Iterator<Item = &MountNode> + '_ {
        self.nodes.values()
    }

    /// Lists mount IDs matching `req` (`listmount(2)` semantics).
    ///
    /// Returns `Ok(None)` when a specific `req.mnt_id != LSMT_ROOT` does not
    /// exist in this tree, `Err(MountError::InvalidValue)` for unknown `flags`
    /// or unsupported `mnt_ns_id`, and at most `max_out.min(MAX_LISTMOUNT_NR)` IDs.
    pub fn list_mounts(
        &self,
        req: &MntIdReq,
        flags: u32,
        max_out: usize,
    ) -> Result<Option<Vec<u64>>, MountError> {
        if (flags & !LISTMOUNT_REVERSE) != 0 || req.mnt_ns_id != 0 {
            return Err(MountError::InvalidValue);
        }
        let list_all = req.mnt_id == LSMT_ROOT;
        if !list_all && !self.nodes.contains_key(&req.mnt_id) {
            return Ok(None);
        }
        let cap = max_out.min(MAX_LISTMOUNT_NR);
        if cap == 0 {
            return Ok(Some(Vec::new()));
        }
        let reverse = (flags & LISTMOUNT_REVERSE) != 0;
        let mut out = Vec::new();
        if reverse {
            for node in self.nodes.values().rev() {
                if !list_all && node.parent_id != req.mnt_id {
                    continue;
                }
                if req.param != 0 && node.id >= req.param {
                    continue;
                }
                out.push(node.id);
                if out.len() >= cap {
                    break;
                }
            }
        } else {
            for node in self.nodes.values() {
                if !list_all && node.parent_id != req.mnt_id {
                    continue;
                }
                if req.param != 0 && node.id <= req.param {
                    continue;
                }
                out.push(node.id);
                if out.len() >= cap {
                    break;
                }
            }
        }
        Ok(Some(out))
    }

    /// Removes `id` and all descendant mount nodes using a bounded BFS.
    pub fn remove_subtree(&mut self, root_id: u64) -> Vec<u64> {
        if !self.nodes.contains_key(&root_id) {
            return Vec::new();
        }
        let mut removed = Vec::new();
        let mut queue = alloc::vec![root_id];
        let mut head = 0usize;
        while head < queue.len() && head < MAX_MOUNTS {
            let cur = queue[head];
            head += 1;
            let Some(node) = self.nodes.remove(&cur) else {
                continue;
            };
            if node.parent_id != 0 && self.edges.get(&(node.parent_id, node.mp_key)) == Some(&cur) {
                self.edges.remove(&(node.parent_id, node.mp_key));
            }
            removed.push(cur);
            for (&child_id, child) in &self.nodes {
                if child.parent_id == cur && queue.len() < MAX_MOUNTS {
                    queue.push(child_id);
                }
            }
        }
        removed
    }

    /// Removes the mount matching `mp_key` (preferred) or `root_key`, and its descendants.
    pub fn remove_by_mp_or_root(&mut self, target_key: (u64, u64)) -> Vec<u64> {
        let candidate = self
            .nodes
            .values()
            .rev()
            .find(|n| n.id != ROOT_MOUNT_ID && n.mp_key == target_key)
            .or_else(|| {
                self.nodes
                    .values()
                    .rev()
                    .find(|n| n.id != ROOT_MOUNT_ID && n.root_key == target_key)
            })
            .map(|n| n.id);
        match candidate {
            Some(id) => self.remove_subtree(id),
            None => Vec::new(),
        }
    }

    /// Bind-mounts `src_mnt_id` (and optionally its current child subtree when
    /// `recursive` is `true`) onto `(dst_parent_id, dst_mp_key)`.
    ///
    /// Returns `(new_root_id, mappings, removed_ids)` where `mappings` contains
    /// `(old_src_id, new_dst_id)` pairs so callers can clone inode handles
    /// without recursing into the newly attached destination edge.
    #[allow(clippy::type_complexity)]
    pub fn bind_subtree(
        &mut self,
        src_mnt_id: u64,
        dst_parent_id: u64,
        dst_mp_key: (u64, u64),
        dst_root_key: (u64, u64),
        recursive: bool,
    ) -> Result<(u64, Vec<(u64, u64)>, Vec<u64>), MountError> {
        let recurse = recursive
            && self
                .nodes
                .get(&src_mnt_id)
                .is_some_and(|n| n.root_key == dst_root_key);
        let snapshot_children: Vec<MountNode> = if recurse {
            self.nodes
                .values()
                .filter(|n| {
                    n.id != ROOT_MOUNT_ID
                        && !(n.parent_id == dst_parent_id && n.mp_key == dst_mp_key)
                })
                .copied()
                .collect()
        } else {
            Vec::new()
        };

        let mut plan: Vec<(u64, u64, (u64, u64), (u64, u64), bool)> = Vec::new();
        if recurse {
            let mut work = alloc::vec![(src_mnt_id, 0usize)];
            let mut head = 0usize;
            while head < work.len() {
                let (cur_src, parent_plan_idx) = work[head];
                head += 1;
                for child in &snapshot_children {
                    if child.parent_id == cur_src {
                        let next_idx = plan.len() + 1;
                        if self.nodes.len().saturating_add(next_idx) >= MAX_MOUNTS {
                            return Err(MountError::MountLimitExceeded);
                        }
                        plan.push((
                            child.id,
                            parent_plan_idx as u64,
                            child.mp_key,
                            child.root_key,
                            child.is_bind,
                        ));
                        work.push((child.id, next_idx));
                    }
                }
            }
        }

        let (new_root, removed) = self.attach(dst_parent_id, dst_mp_key, dst_root_key, true)?;
        let mut mappings = alloc::vec![(src_mnt_id, new_root)];
        for (old_id, parent_plan_idx, mp_key, root_key, is_bind) in plan {
            let new_parent = mappings[parent_plan_idx as usize].1;
            let (child_new_id, _) = self.attach(new_parent, mp_key, root_key, is_bind)?;
            mappings.push((old_id, child_new_id));
        }
        Ok((new_root, mappings, removed))
    }

    /// Atomically moves `src_mnt_id` onto `(dst_parent_id, dst_mp_key)`,
    /// preserving its mount ID and attached submounts.
    pub fn move_node(
        &mut self,
        src_mnt_id: u64,
        dst_parent_id: u64,
        dst_mp_key: (u64, u64),
    ) -> Result<Vec<u64>, MountError> {
        if src_mnt_id == ROOT_MOUNT_ID || !self.nodes.contains_key(&src_mnt_id) {
            return Err(MountError::InvalidValue);
        }
        if dst_parent_id != 0 && !self.nodes.contains_key(&dst_parent_id) {
            return Err(MountError::InvalidValue);
        }
        // Reject moving a mount onto itself or any descendant.
        let mut walk = dst_parent_id;
        let mut steps = 0usize;
        while walk != 0 && steps <= MAX_MOUNTS {
            if walk == src_mnt_id {
                return Err(MountError::BindCycle);
            }
            walk = match self.nodes.get(&walk) {
                Some(n) => n.parent_id,
                None => return Err(MountError::InvalidValue),
            };
            steps += 1;
        }
        let (old_parent, old_mp) = {
            let n = self
                .nodes
                .get(&src_mnt_id)
                .ok_or(MountError::InvalidValue)?;
            (n.parent_id, n.mp_key)
        };
        if old_parent == dst_parent_id && old_mp == dst_mp_key {
            return Ok(Vec::new());
        }
        if self.edges.get(&(old_parent, old_mp)) == Some(&src_mnt_id) {
            self.edges.remove(&(old_parent, old_mp));
        }
        let removed = match self.edges.remove(&(dst_parent_id, dst_mp_key)) {
            Some(old_dst) if old_dst != src_mnt_id => self.remove_subtree(old_dst),
            _ => Vec::new(),
        };
        if let Some(n) = self.nodes.get_mut(&src_mnt_id) {
            n.parent_id = dst_parent_id;
            n.mp_key = dst_mp_key;
        }
        self.edges.insert((dst_parent_id, dst_mp_key), src_mnt_id);
        Ok(removed)
    }

    /// Promotes `new_root_id` to [`ROOT_MOUNT_ID`] within a private mount tree,
    /// keeping its subtree attached and returning all evicted node IDs.
    pub fn pivot_to_root(&mut self, new_root_id: u64) -> Result<Vec<u64>, MountError> {
        if new_root_id == ROOT_MOUNT_ID || !self.nodes.contains_key(&new_root_id) {
            return Err(MountError::InvalidValue);
        }
        let mut keep = alloc::collections::BTreeSet::new();
        let mut queue = alloc::vec![new_root_id];
        let mut head = 0usize;
        while head < queue.len() && head < MAX_MOUNTS {
            let cur = queue[head];
            head += 1;
            if !keep.insert(cur) {
                continue;
            }
            for (&cid, node) in &self.nodes {
                if node.parent_id == cur && !keep.contains(&cid) && queue.len() < MAX_MOUNTS {
                    queue.push(cid);
                }
            }
        }
        let new_root = self
            .nodes
            .remove(&new_root_id)
            .ok_or(MountError::InvalidValue)?;
        let mut evicted = Vec::new();
        let all_ids: Vec<u64> = self.nodes.keys().copied().collect();
        for id in all_ids {
            if !keep.contains(&id) {
                self.nodes.remove(&id);
                evicted.push(id);
            }
        }
        self.edges
            .retain(|_, cid| keep.contains(cid) && *cid != new_root_id);
        for node in self.nodes.values_mut() {
            if node.parent_id == new_root_id {
                self.edges.remove(&(new_root_id, node.mp_key));
                node.parent_id = ROOT_MOUNT_ID;
                self.edges.insert((ROOT_MOUNT_ID, node.mp_key), node.id);
            }
        }
        self.nodes.insert(
            ROOT_MOUNT_ID,
            MountNode {
                id: ROOT_MOUNT_ID,
                parent_id: 0,
                mp_key: new_root.root_key,
                root_key: new_root.root_key,
                is_bind: false,
            },
        );
        Ok(evicted)
    }
}

/// Validates absolute normalized paths for `pivot_root(new_root, put_old)`.
///
/// Rejects empty, relative, root (`"/"`), and `put_old` outside `new_root`
/// (component-boundary safe). Returns `Ok(None)` for the `put_old == new_root`
/// self-pivot idiom (`pivot_root(".", ".")`), or `Ok(Some(rel_path))` where
/// `rel_path` starts with `'/'` relative to `new_root`.
pub fn validate_pivot_root_paths(
    new_root: &str,
    put_old: &str,
) -> Result<Option<String>, MountError> {
    if !new_root.starts_with('/') || !put_old.starts_with('/') {
        return Err(MountError::InvalidValue);
    }
    let nr = if new_root.len() > 1 {
        new_root.trim_end_matches('/')
    } else {
        new_root
    };
    let po = if put_old.len() > 1 {
        put_old.trim_end_matches('/')
    } else {
        put_old
    };
    if nr == "/" {
        return Err(MountError::InvalidValue);
    }
    if po == nr {
        return Ok(None);
    }
    match po.strip_prefix(nr) {
        Some(rel) if rel.starts_with('/') => Ok(Some(String::from(rel))),
        _ => Err(MountError::InvalidValue),
    }
}

/// Generic mount-namespace container pairing a [`MountTree`] with mount payloads.
#[derive(Clone, Debug)]
pub struct MountMap<V> {
    tree: MountTree,
    values: BTreeMap<u64, V>,
    meta: BTreeMap<u64, MountMetaEntry>,
    nosuid_ids: BTreeSet<u64>,
    security: MountSecurityTable,
    self_pivot_old_root_pending: bool,
}

impl<V> Default for MountMap<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> MountMap<V> {
    /// Creates an empty [`MountMap`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tree: MountTree::new(),
            values: BTreeMap::new(),
            meta: BTreeMap::new(),
            nosuid_ids: BTreeSet::new(),
            security: MountSecurityTable::new(),
            self_pivot_old_root_pending: false,
        }
    }

    /// Returns the number of mounted nodes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tree.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    /// Installs or replaces the root mount payload at [`ROOT_MOUNT_ID`].
    pub fn set_root(&mut self, root_key: (u64, u64), value: V) -> Result<u64, MountError> {
        let id = self.tree.set_root(root_key)?;
        self.values.insert(id, value);
        Ok(id)
    }

    /// Records display and flag metadata for mount node `id`.
    pub fn set_meta(&mut self, id: u64, info: MountMetaEntry) {
        if self.tree.node(id).is_some() {
            self.meta.insert(id, info);
        }
    }

    /// Updates `nosuid` flag on mount node `id`, returning whether it existed.
    pub fn set_nosuid(&mut self, id: u64, nosuid: bool) -> bool {
        if self.tree.node(id).is_none() {
            return false;
        }
        if nosuid {
            self.nosuid_ids.insert(id);
        } else {
            self.nosuid_ids.remove(&id);
        }
        true
    }

    /// Returns `true` when mount node `id` has `MS_NOSUID` set.
    #[must_use]
    pub fn is_nosuid(&self, id: u64) -> bool {
        self.nosuid_ids.contains(&id)
    }

    /// Records `(MountFlags, locked_mask)` security state inside this namespace.
    pub fn record_security(
        &mut self,
        key: (u64, u64),
        flags: MountFlags,
        in_user_ns: bool,
    ) -> Result<(), MountError> {
        self.security.record_mount(key, flags, in_user_ns)
    }

    /// Validates and updates remount security state strictly inside this namespace.
    pub fn remount_security(
        &mut self,
        key: (u64, u64),
        requested: MountFlags,
        has_cap_sys_admin: bool,
        in_user_ns: bool,
    ) -> Result<MountFlags, MountError> {
        self.security
            .remount(key, requested, has_cap_sys_admin, in_user_ns)
    }

    /// Returns stored `(MountFlags, locked_mask)` security state inside this namespace.
    #[must_use]
    pub fn get_security(&self, key: (u64, u64)) -> Option<(MountFlags, u64)> {
        self.security.get(key)
    }

    /// Removes stored mount security state inside this namespace.
    pub fn remove_security(&mut self, key: (u64, u64)) {
        self.security.remove(key);
    }

    /// Updates `read_only` flag on mount node `id`, returning whether it existed.
    pub fn set_read_only(&mut self, id: u64, read_only: bool) -> bool {
        if let Some(m) = self.meta.get_mut(&id) {
            m.read_only = read_only;
            return true;
        }
        false
    }

    /// Returns `true` when mount node `id` has `read_only` set.
    #[must_use]
    pub fn is_read_only(&self, id: u64) -> bool {
        self.meta.get(&id).is_some_and(|m| m.read_only)
    }

    /// Updates display `mount_point` and `source` on all nodes mounted at `mp_key`.
    pub fn set_label_for_mp(&mut self, mp_key: (u64, u64), mount_point: &str, source: &str) {
        for n in self.tree.nodes() {
            if n.mp_key == mp_key
                && let Some(m) = self.meta.get_mut(&n.id)
            {
                m.mount_point = String::from(mount_point);
                m.source = String::from(source);
            }
        }
    }

    /// Returns metadata for mount node `id`, if recorded.
    #[must_use]
    pub fn meta(&self, id: u64) -> Option<&MountMetaEntry> {
        self.meta.get(&id)
    }

    /// Projects all nodes into `mountinfo` records using node metadata when present
    /// and `fallback` lookup by `mp_key` otherwise.
    pub fn project_records<R>(
        &self,
        mut from_meta: impl FnMut(&MountNode, &MountMetaEntry) -> R,
        mut from_fallback: impl FnMut(&MountNode) -> Option<R>,
    ) -> Vec<R> {
        let mut out = Vec::with_capacity(self.tree.len());
        for (node, meta) in self.entries_with_meta() {
            if let Some(m) = meta {
                out.push(from_meta(node, m));
            } else if let Some(r) = from_fallback(node) {
                out.push(r);
            }
        }
        out
    }

    /// Returns `(mount_id, is_mount_root)` for `key` if it is a mount root.
    #[must_use]
    pub fn mount_info_for_root(&self, key: (u64, u64)) -> Option<(u64, bool)> {
        self.mount_id_for_root(key).map(|id| (id, true))
    }

    /// Iterates over all `(node, Option<&MountMetaEntry>)` entries.
    pub fn entries_with_meta(
        &self,
    ) -> impl Iterator<Item = (&MountNode, Option<&MountMetaEntry>)> + '_ {
        self.tree.nodes().map(|n| (n, self.meta.get(&n.id)))
    }

    /// Attaches `value` at `(parent_id, mp_key)`, returning evicted payloads.
    pub fn attach(
        &mut self,
        parent_id: u64,
        mp_key: (u64, u64),
        root_key: (u64, u64),
        value: V,
        is_bind: bool,
    ) -> Result<(u64, Vec<V>), MountError> {
        let (id, removed) = self.tree.attach(parent_id, mp_key, root_key, is_bind)?;
        for old in &removed {
            self.meta.remove(old);
            self.nosuid_ids.remove(old);
        }
        let evicted = removed
            .into_iter()
            .filter_map(|old| self.values.remove(&old))
            .collect();
        self.values.insert(id, value);
        Ok((id, evicted))
    }

    /// Attaches `value` with optional `meta` at `(parent_id, mp_key)`.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_with_meta(
        &mut self,
        parent_id: u64,
        mp_key: (u64, u64),
        root_key: (u64, u64),
        value: V,
        is_bind: bool,
        meta: Option<MountMetaEntry>,
    ) -> Result<(u64, Vec<V>), MountError> {
        let (id, evicted) = self.attach(parent_id, mp_key, root_key, value, is_bind)?;
        if let Some(info) = meta {
            self.meta.insert(id, info);
        }
        Ok((id, evicted))
    }

    /// Bind-mounts from `src_mnt` onto `(parent_id, mp_key)`, cloning submounts when `recursive`.
    /// When `dst_path` is provided, cloned submount paths are rebased under `dst_path`.
    #[allow(clippy::too_many_arguments)]
    pub fn bind_from(
        &mut self,
        src_mnt: u64,
        parent_id: u64,
        mp_key: (u64, u64),
        dst_root_key: (u64, u64),
        value: V,
        recursive: bool,
        mut clone_bind: impl FnMut(&V) -> V,
    ) -> Result<(u64, Vec<V>), MountError> {
        self.bind_from_with_path(
            src_mnt,
            parent_id,
            mp_key,
            dst_root_key,
            value,
            recursive,
            None,
            None,
            &mut clone_bind,
        )
    }

    /// Bind-mounts from `src_mnt` onto `(parent_id, mp_key)`, rebasing cloned metadata paths.
    #[allow(clippy::too_many_arguments)]
    pub fn bind_from_with_path(
        &mut self,
        src_mnt: u64,
        parent_id: u64,
        mp_key: (u64, u64),
        dst_root_key: (u64, u64),
        value: V,
        recursive: bool,
        dst_meta: Option<MountMetaEntry>,
        dst_path: Option<&str>,
        clone_bind: impl FnMut(&V) -> V,
    ) -> Result<(u64, Vec<V>), MountError> {
        self.bind_from_with_paths(
            src_mnt,
            parent_id,
            mp_key,
            dst_root_key,
            value,
            recursive,
            dst_meta,
            dst_path,
            dst_path,
            clone_bind,
        )
    }

    /// Bind-mounts from `src_mnt` onto `(parent_id, mp_key)`, matching nested
    /// subdirectory submounts against `src_path` and rebasing metadata paths
    /// from `src_path` to `dst_path`.
    #[allow(clippy::too_many_arguments)]
    pub fn bind_from_with_paths(
        &mut self,
        src_mnt: u64,
        parent_id: u64,
        mp_key: (u64, u64),
        dst_root_key: (u64, u64),
        value: V,
        recursive: bool,
        dst_meta: Option<MountMetaEntry>,
        src_path: Option<&str>,
        dst_path: Option<&str>,
        mut clone_bind: impl FnMut(&V) -> V,
    ) -> Result<(u64, Vec<V>), MountError> {
        let src_is_root = self
            .tree
            .node(src_mnt)
            .is_some_and(|n| n.root_key == dst_root_key);
        let src_prefix = if src_is_root {
            self.meta.get(&src_mnt).map(|m| m.mount_point.clone())
        } else {
            src_path.map(String::from)
        };
        let src_fs_label = self
            .meta
            .get(&src_mnt)
            .filter(|m| !m.fstype.is_empty() && m.fstype != "bind")
            .map(|m| (m.fstype.clone(), m.source.clone()));
        let (new_root, mut mappings, removed) =
            self.tree
                .bind_subtree(src_mnt, parent_id, mp_key, dst_root_key, recursive)?;
        // Recursive bind of a subdirectory (e.g. `mount(p, p, MS_BIND | MS_REC)`
        // for `ProtectSystem=full` or `mount(src, dst, MS_BIND | MS_REC)` for
        // `ReadWritePaths=/run/resolvconf`) must carry child mounts under `src`
        // onto the new mount node so path walks crossing `new_root` do not fall
        // back to the underlying file or miss nested submounts.
        if recursive
            && !src_is_root
            && let Some(sp) = src_path
        {
            let trimmed = sp.trim_end_matches('/');
            struct ChildMount {
                old_id: u64,
                mp_key: (u64, u64),
                root_key: (u64, u64),
                is_bind: bool,
            }
            let child_ids: Vec<ChildMount> = self
                .tree
                .nodes
                .values()
                .filter(|n| n.parent_id == src_mnt && n.id != new_root && n.id != ROOT_MOUNT_ID)
                .filter(|n| {
                    self.meta.get(&n.id).is_some_and(|m| {
                        if trimmed.is_empty() {
                            m.mount_point.starts_with('/')
                        } else {
                            m.mount_point
                                .strip_prefix(trimmed)
                                .is_some_and(|r| r.starts_with('/'))
                        }
                    })
                })
                .map(|n| ChildMount {
                    old_id: n.id,
                    mp_key: n.mp_key,
                    root_key: n.root_key,
                    is_bind: n.is_bind,
                })
                .collect();
            for c in child_ids {
                if let Ok((_, sub_maps, _)) = self
                    .tree
                    .bind_subtree(c.old_id, new_root, c.mp_key, c.root_key, true)
                {
                    mappings.extend(sub_maps);
                } else if let Ok((c_new, _)) =
                    self.tree.attach(new_root, c.mp_key, c.root_key, c.is_bind)
                {
                    mappings.push((c.old_id, c_new));
                }
            }
        }
        let cloned: Vec<(u64, V, Option<MountMetaEntry>, bool)> = mappings
            .into_iter()
            .filter_map(|(old_id, new_id)| {
                let v = self.values.get(&old_id).map(&mut clone_bind)?;
                let mut m = self.meta.get(&old_id).cloned();
                if let (Some(info), Some(old_p), Some(new_p)) =
                    (m.as_mut(), src_prefix.as_deref(), dst_path)
                {
                    info.mount_point = rebase_mount_path(old_p, new_p, &info.mount_point);
                }
                let nosuid = self.nosuid_ids.contains(&old_id);
                Some((new_id, v, m, nosuid))
            })
            .collect();
        for old in &removed {
            self.meta.remove(old);
            self.nosuid_ids.remove(old);
        }
        let evicted = removed
            .into_iter()
            .filter_map(|old| self.values.remove(&old))
            .collect();
        for (new_id, v, m, nosuid) in cloned {
            self.values.insert(new_id, v);
            if let Some(info) = m {
                self.meta.insert(new_id, info);
            }
            if nosuid {
                self.nosuid_ids.insert(new_id);
            }
        }
        self.values.insert(new_root, value);
        if let Some(mut info) = dst_meta {
            if info.fstype == "bind"
                && let Some((ft, src)) = src_fs_label
            {
                info.fstype = ft;
                info.source = src;
            }
            self.meta.insert(new_root, info);
        }
        if self.nosuid_ids.contains(&src_mnt) {
            self.nosuid_ids.insert(new_root);
        }
        Ok((new_root, evicted))
    }

    /// Atomically moves `src_mnt` onto `(dst_parent_id, dst_mp_key)`, returning evicted payloads.
    pub fn move_mount(
        &mut self,
        src_mnt: u64,
        dst_parent_id: u64,
        dst_mp_key: (u64, u64),
    ) -> Result<Vec<V>, MountError> {
        self.move_mount_to(src_mnt, dst_parent_id, dst_mp_key, None)
    }

    /// Atomically moves `src_mnt` onto `(dst_parent_id, dst_mp_key)` and rebases
    /// metadata paths for `src_mnt` and its descendants when `dst_path` is provided.
    pub fn move_mount_to(
        &mut self,
        src_mnt: u64,
        dst_parent_id: u64,
        dst_mp_key: (u64, u64),
        dst_path: Option<&str>,
    ) -> Result<Vec<V>, MountError> {
        let old_prefix = self.meta.get(&src_mnt).map(|m| m.mount_point.clone());
        let removed = self.tree.move_node(src_mnt, dst_parent_id, dst_mp_key)?;
        for old in &removed {
            self.meta.remove(old);
            self.nosuid_ids.remove(old);
        }
        if let (Some(old_p), Some(new_p)) = (old_prefix.as_deref(), dst_path) {
            let mut ids = alloc::vec![src_mnt];
            let mut head = 0usize;
            while head < ids.len() && head < MAX_MOUNTS {
                let cur = ids[head];
                head += 1;
                if let Some(info) = self.meta.get_mut(&cur) {
                    info.mount_point = rebase_mount_path(old_p, new_p, &info.mount_point);
                }
                for n in self.tree.nodes() {
                    if n.parent_id == cur && ids.len() < MAX_MOUNTS {
                        ids.push(n.id);
                    }
                }
            }
        }
        Ok(removed
            .into_iter()
            .filter_map(|old| self.values.remove(&old))
            .collect())
    }

    /// Promotes `new_root_id` to [`ROOT_MOUNT_ID`] and rebases remaining metadata paths to `"/"`.
    pub fn pivot_to_root(&mut self, new_root_id: u64) -> Result<Vec<V>, MountError> {
        let old_prefix = self.meta.get(&new_root_id).map(|m| m.mount_point.clone());
        let evicted_ids = self.tree.pivot_to_root(new_root_id)?;
        self.self_pivot_old_root_pending = false;
        let new_root_val = self.values.remove(&new_root_id);
        let new_root_meta = self.meta.remove(&new_root_id);
        let new_root_nosuid = self.nosuid_ids.remove(&new_root_id);
        let mut evicted = Vec::new();
        for id in evicted_ids {
            self.meta.remove(&id);
            self.nosuid_ids.remove(&id);
            if let Some(v) = self.values.remove(&id) {
                evicted.push(v);
            }
        }
        if let Some(v) = new_root_val {
            self.values.insert(ROOT_MOUNT_ID, v);
        }
        if let Some(mut m) = new_root_meta {
            m.mount_point = String::from("/");
            self.meta.insert(ROOT_MOUNT_ID, m);
        }
        if new_root_nosuid {
            self.nosuid_ids.insert(ROOT_MOUNT_ID);
        } else {
            self.nosuid_ids.remove(&ROOT_MOUNT_ID);
        }
        if let Some(old_p) = old_prefix.as_deref() {
            for (&id, info) in &mut self.meta {
                if id != ROOT_MOUNT_ID {
                    info.mount_point = rebase_mount_path(old_p, "/", &info.mount_point);
                }
            }
        }
        Ok(evicted)
    }

    /// Promotes `new_root_id` to [`ROOT_MOUNT_ID`] and optionally re-attaches the
    /// previous root mount at `put_old = (old_parent_mnt, mp_key, rel_path)`
    /// inside the new root tree (`pivot_root(2)` semantics).
    ///
    /// Passing `put_old = None` handles `pivot_root(".", ".")` without creating
    /// a self-mount cycle.
    pub fn pivot_root_with_old(
        &mut self,
        new_root_id: u64,
        put_old: Option<(u64, (u64, u64), &str)>,
    ) -> Result<Vec<V>, MountError> {
        if new_root_id == ROOT_MOUNT_ID || self.tree.node(new_root_id).is_none() {
            return Err(MountError::InvalidValue);
        }
        let old_root_key = self.tree.node(ROOT_MOUNT_ID).map(|n| n.root_key);
        let old_root_val = self.values.remove(&ROOT_MOUNT_ID);
        let old_root_meta = self.meta.remove(&ROOT_MOUNT_ID);
        let old_root_nosuid = self.nosuid_ids.remove(&ROOT_MOUNT_ID);

        let evicted = self.pivot_to_root(new_root_id)?;
        self.self_pivot_old_root_pending = put_old.is_none();

        if let (Some((old_parent, old_mp_key, rel_path)), Some(old_key), Some(old_val)) =
            (put_old, old_root_key, old_root_val)
        {
            let target_parent = if old_parent == new_root_id {
                ROOT_MOUNT_ID
            } else {
                old_parent
            };
            if self.tree.node(target_parent).is_some() {
                let mut meta = old_root_meta.unwrap_or_else(|| {
                    MountMetaEntry::new_fs(rel_path, "oldroot", "oldroot", old_key.0, false, false)
                });
                meta.mount_point = String::from(rel_path);
                let (old_id, _) = self.attach_with_meta(
                    target_parent,
                    old_mp_key,
                    old_key,
                    old_val,
                    false,
                    Some(meta),
                )?;
                if old_root_nosuid {
                    self.nosuid_ids.insert(old_id);
                }
            }
        }
        Ok(evicted)
    }

    /// Returns `true` when `pivot_root(".", ".")` left a stacked old root waiting
    /// to be detached by `umount2(".", MNT_DETACH)`.
    #[must_use]
    pub const fn has_self_pivot_old_root(&self) -> bool {
        self.self_pivot_old_root_pending
    }

    /// Consumes a pending stacked old-root overlay left by `pivot_root(".", ".")`
    /// when `target_key` matches the current root mount (`ROOT_MOUNT_ID`).
    pub fn pop_self_pivot_old_root(&mut self, target_key: (u64, u64)) -> bool {
        if self.self_pivot_old_root_pending
            && self
                .tree
                .node(ROOT_MOUNT_ID)
                .is_some_and(|n| n.root_key == target_key || n.mp_key == target_key)
        {
            self.self_pivot_old_root_pending = false;
            true
        } else {
            false
        }
    }

    /// Returns the highest (most recently attached) mount ID whose root filesystem ID matches `fs_id`.
    #[must_use]
    pub fn mount_id_for_fs(&self, fs_id: u64) -> Option<u64> {
        self.tree.mount_id_for_fs(fs_id)
    }

    /// Looks up the child mount at `(parent_id, mp_key)`.
    #[must_use]
    pub fn child(&self, parent_id: u64, mp_key: (u64, u64)) -> Option<(u64, &V)> {
        let id = self.tree.child_mount(parent_id, mp_key)?;
        Some((id, self.values.get(&id)?))
    }

    /// Removes the mount matching `target_key` (mountpoint or root) and its subtree.
    pub fn remove_by_mp_or_root(&mut self, target_key: (u64, u64)) -> Vec<V> {
        let removed = self.tree.remove_by_mp_or_root(target_key);
        for old in &removed {
            self.meta.remove(old);
            self.nosuid_ids.remove(old);
        }
        removed
            .into_iter()
            .filter_map(|id| self.values.remove(&id))
            .collect()
    }

    /// Returns `true` if `key` is the target root of any mount node.
    #[must_use]
    pub fn is_mount_root(&self, key: (u64, u64)) -> bool {
        self.tree.is_mount_root(key)
    }

    /// Returns `true` if `key` is the target root of `mnt_id`.
    #[must_use]
    pub fn is_mount_root_in(&self, key: (u64, u64), mnt_id: u64) -> bool {
        self.tree.node(mnt_id).is_some_and(|n| n.root_key == key)
    }

    /// Returns `(mount_id, true)` if `key` is a mount root in this map.
    #[must_use]
    pub fn mount_id_for_root(&self, key: (u64, u64)) -> Option<u64> {
        self.tree.mount_id_for_root(key)
    }

    /// Iterates over mountpoint inode keys.
    pub fn mp_keys(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.tree.mp_keys()
    }

    /// Iterates over mounted payloads.
    pub fn values(&self) -> impl Iterator<Item = &V> + '_ {
        self.values.values()
    }

    /// Lists mount IDs matching `req` (`listmount(2)` semantics).
    pub fn list_mounts(
        &self,
        req: &MntIdReq,
        flags: u32,
        max_out: usize,
    ) -> Result<Option<Vec<u64>>, MountError> {
        self.tree.list_mounts(req, flags, max_out)
    }

    /// Projects this map into a new [`MountMap`] with identical topology and metadata.
    #[must_use]
    pub fn map_values<U>(&self, mut f: impl FnMut(&V) -> U) -> MountMap<U> {
        MountMap {
            tree: self.tree.clone(),
            values: self.values.iter().map(|(&k, v)| (k, f(v))).collect(),
            meta: self.meta.clone(),
            nosuid_ids: self.nosuid_ids.clone(),
            security: self.security.clone(),
            self_pivot_old_root_pending: self.self_pivot_old_root_pending,
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn mount_tree_isolates_bind_root_submounts_from_global_dev() {
        let mut tree = MountTree::new();
        let root = tree.set_root((10, 2)).unwrap();
        assert_eq!(root, ROOT_MOUNT_ID);
        let dev = tree.attach(root, (10, 5), (1, 0), false).unwrap().0;
        let run = tree.attach(root, (10, 6), (17, 1), false).unwrap().0;

        // Bind-mount `/` onto `/run/systemd/mount-rootfs` recursively.
        let (mr, mappings, removed) = tree
            .bind_subtree(root, run, (17, 99), (10, 2), true)
            .unwrap();
        assert!(removed.is_empty());
        assert_ne!(mr, root);
        assert!(mappings.len() >= 3);

        let mr_dev = tree.child_mount(mr, (10, 5)).expect("cloned dev submount");
        assert_ne!(mr_dev, dev);

        // Overmount tmpfs on `/run/systemd/mount-rootfs/dev`; original `/dev` stays untouched.
        let (new_tmpfs_dev, replaced) = tree.attach(mr, (10, 5), (99, 1), false).unwrap();
        assert_eq!(replaced, alloc::vec![mr_dev]);
        assert_eq!(tree.child_mount(root, (10, 5)), Some(dev));
        assert_eq!(tree.child_mount(mr, (10, 5)), Some(new_tmpfs_dev));
        assert_ne!(new_tmpfs_dev, dev);
    }

    #[test]
    fn mount_tree_self_bind_domainname_gets_distinct_mnt_id() {
        let mut tree = MountTree::new();
        let root = tree.set_root((10, 2)).unwrap();
        let proc_mnt = tree.attach(root, (10, 4), (2, 0), false).unwrap().0;
        let dom_key = (2, 42);
        assert_eq!(tree.child_mount(proc_mnt, dom_key), None);
        assert!(!tree.is_mount_root(dom_key));

        let (dom_mnt, _) = tree.attach(proc_mnt, dom_key, dom_key, true).unwrap();
        assert_ne!(dom_mnt, proc_mnt);
        assert_eq!(tree.child_mount(proc_mnt, dom_key), Some(dom_mnt));
        assert!(tree.is_mount_root(dom_key));
        assert_eq!(tree.mount_id_for_root(dom_key), Some(dom_mnt));
    }

    #[test]
    fn mount_tree_remove_subtree_and_capacity_limit() {
        let mut tree = MountTree::new();
        let root = tree.set_root((10, 2)).unwrap();
        let a = tree.attach(root, (10, 10), (20, 1), false).unwrap().0;
        let b = tree.attach(a, (20, 2), (30, 1), false).unwrap().0;
        assert_eq!(tree.len(), 3);
        let removed = tree.remove_by_mp_or_root((10, 10));
        assert_eq!(removed, alloc::vec![a, b]);
        assert_eq!(tree.len(), 1);
        assert_eq!(tree.child_mount(root, (10, 10)), None);
        assert!(tree.node(ROOT_MOUNT_ID).is_some());
    }

    #[test]
    fn mount_tree_enforces_max_mounts() {
        let mut tree = MountTree::new();
        let root = tree.set_root((10, 2)).unwrap();
        for i in 1..MAX_MOUNTS {
            tree.attach(root, (10, i as u64 + 100), (100 + i as u64, 1), false)
                .unwrap();
        }
        assert_eq!(tree.len(), MAX_MOUNTS);
        assert_eq!(
            tree.attach(root, (10, 99999), (99999, 1), false),
            Err(MountError::MountLimitExceeded)
        );
        // Replacing an existing edge succeeds even at capacity.
        let (rep, _) = tree.attach(root, (10, 101), (201, 1), false).unwrap();
        assert_eq!(tree.child_mount(root, (10, 101)), Some(rep));
        assert_eq!(tree.len(), MAX_MOUNTS);
    }

    #[test]
    fn mount_map_bind_and_project_snapshot() {
        let mut global = MountMap::new();
        let root = global.set_root((10, 2), "root").unwrap();
        let dev = global
            .attach(root, (10, 5), (1, 0), "dev", false)
            .unwrap()
            .0;
        let run = global
            .attach(root, (10, 6), (17, 1), "run", false)
            .unwrap()
            .0;

        let mut ns = global.map_values(|v| *v);
        assert_eq!(ns.child(root, (10, 5)), Some((dev, &"dev")));
        let (_, evicted) = ns
            .bind_from(root, run, (17, 99), (10, 2), "root_bind", true, |v| *v)
            .unwrap();
        assert!(evicted.is_empty());
        let (mr_id, _) = ns.child(run, (17, 99)).unwrap();
        let (mr_dev_id, _) = ns.child(mr_id, (10, 5)).unwrap();
        assert_ne!(mr_dev_id, dev);
        let (_, ev) = ns.attach(mr_id, (10, 5), (77, 1), "tmpdev", false).unwrap();
        assert_eq!(ev, alloc::vec!["dev"]);
        assert_eq!(ns.child(root, (10, 5)), Some((dev, &"dev")));
        assert_eq!(ns.child(mr_id, (10, 5)).map(|(_, v)| *v), Some("tmpdev"));
        assert!(ns.is_mount_root((77, 1)));
    }

    #[test]
    fn mount_map_is_mount_root_in_distinguishes_parent_and_bind_child() {
        let mut map = MountMap::new();
        let root = map.set_root((10, 2), "root").unwrap();
        let run = map.attach(root, (10, 6), (17, 1), "run", false).unwrap().0;
        let _ = map
            .bind_from(root, run, (17, 99), (10, 2), "mr", true, |v| *v)
            .unwrap();
        let (mr, _) = map.child(run, (17, 99)).unwrap();
        let (mr_run, _) = map.child(mr, (10, 6)).unwrap();

        assert!(map.is_mount_root_in((17, 1), run));
        assert!(!map.is_mount_root_in((17, 1), root));
        assert!(map.is_mount_root_in((17, 1), mr_run));
        assert!(!map.is_mount_root_in((17, 1), mr));
        assert!(!map.is_mount_root_in((17, 42), run));
        assert_ne!(mr_run, mr);
        assert_ne!(mr_run, run);
    }

    #[test]
    fn mount_map_rebase_bind_move_and_pivot_to_root() {
        assert_eq!(
            rebase_mount_path("/", "/run/systemd/mount-rootfs", "/sys/fs/cgroup"),
            "/run/systemd/mount-rootfs/sys/fs/cgroup"
        );
        assert_eq!(
            rebase_mount_path(
                "/run/systemd/mount-rootfs",
                "/",
                "/run/systemd/mount-rootfs/proc"
            ),
            "/proc"
        );
        assert_eq!(
            rebase_mount_path(
                "/run/systemd/mount-rootfs",
                "/",
                "/run/systemd/mount-rootfs"
            ),
            "/"
        );
        assert_eq!(fallback_mount_point(Some("procfs")), Some("/proc"));
        assert_eq!(classify_mknod_mode(0o100000), MknodKind::Regular);
        assert_eq!(classify_mknod_mode(0o020660), MknodKind::Device);

        let mut ns = MountMap::new();
        let root = ns.set_root((10, 2), "root").unwrap();
        ns.set_meta(
            root,
            MountMetaEntry::new_fs("/", "root", "root", 10, false, false),
        );
        let sys = ns
            .attach_with_meta(
                root,
                (10, 3),
                (3, 1),
                "sys",
                false,
                MountMetaEntry::from_fs_driver(None, Some("sysfs"), 3, false),
            )
            .unwrap()
            .0;
        let cgroup = ns
            .attach_with_meta(
                sys,
                (3, 4),
                (4, 1),
                "cgroup",
                false,
                MountMetaEntry::from_fs_driver(Some("/sys/fs/cgroup"), Some("cgroupfs"), 4, true),
            )
            .unwrap()
            .0;
        let run = ns
            .attach_with_meta(
                root,
                (10, 6),
                (17, 1),
                "run",
                false,
                MountMetaEntry::from_fs_driver(Some("/run"), Some("tmpfs"), 17, false),
            )
            .unwrap()
            .0;
        let (mr, _) = ns
            .bind_from_with_path(
                root,
                run,
                (17, 99),
                (10, 2),
                "mr",
                true,
                Some(MountMetaEntry::new_bind("/run/systemd/mount-rootfs", 10)),
                Some("/run/systemd/mount-rootfs"),
                |v| *v,
            )
            .unwrap();
        let (mr_sys, _) = ns.child(mr, (10, 3)).unwrap();
        let (mr_cg, _) = ns.child(mr_sys, (3, 4)).unwrap();
        assert_eq!(
            ns.meta(mr_sys).unwrap().mount_point,
            "/run/systemd/mount-rootfs/sys"
        );
        assert_eq!(
            ns.meta(mr_cg).unwrap().mount_point,
            "/run/systemd/mount-rootfs/sys/fs/cgroup"
        );

        assert_eq!(
            ns.pivot_to_root(ROOT_MOUNT_ID),
            Err(MountError::InvalidValue)
        );
        let evicted = ns.pivot_to_root(mr).unwrap();
        assert!(
            evicted.contains(&"sys") && evicted.contains(&"cgroup") && evicted.contains(&"run")
        );
        assert_eq!(ns.child(ROOT_MOUNT_ID, (10, 3)), Some((mr_sys, &"sys")));
        assert_eq!(ns.child(mr_sys, (3, 4)), Some((mr_cg, &"cgroup")));
        assert_eq!(ns.meta(ROOT_MOUNT_ID).unwrap().mount_point, "/");
        assert_eq!(ns.meta(mr_sys).unwrap().mount_point, "/sys");
        assert_eq!(ns.meta(mr_cg).unwrap().mount_point, "/sys/fs/cgroup");
        assert_ne!(sys, cgroup);
        assert_ne!(mr_sys, sys);
    }

    #[test]
    fn mount_map_move_mount_preserves_subtree_and_rejects_cycle() {
        let mut ns = MountMap::new();
        let root = ns.set_root((10, 2), "root").unwrap();
        let run = ns.attach(root, (10, 6), (17, 1), "run", false).unwrap().0;
        let tmp_dev = ns
            .attach(run, (17, 50), (88, 1), "tmpdev", false)
            .unwrap()
            .0;
        let pts = ns
            .attach(tmp_dev, (88, 2), (33, 1), "pts", false)
            .unwrap()
            .0;
        let mr = ns.attach(run, (17, 99), (10, 2), "mr", true).unwrap().0;
        let old_mr_dev = ns.attach(mr, (10, 5), (1, 0), "old_dev", true).unwrap().0;

        assert_eq!(
            ns.move_mount(tmp_dev, tmp_dev, (88, 9)),
            Err(MountError::BindCycle)
        );
        assert_eq!(
            ns.move_mount(root, mr, (10, 9)),
            Err(MountError::InvalidValue)
        );
        let ev = ns.move_mount(tmp_dev, mr, (10, 5)).unwrap();
        assert_eq!(ev, alloc::vec!["old_dev"]);
        assert_ne!(tmp_dev, old_mr_dev);
        assert_eq!(ns.child(run, (17, 50)), None);
        assert_eq!(ns.child(mr, (10, 5)), Some((tmp_dev, &"tmpdev")));
        assert_eq!(ns.child(tmp_dev, (88, 2)), Some((pts, &"pts")));
    }

    #[test]
    fn mount_tree_rejects_missing_parent_on_attach_and_move() {
        let mut tree = MountTree::new();
        let root = tree.set_root((10, 2)).unwrap();
        let child = tree.attach(root, (10, 5), (20, 1), false).unwrap().0;

        assert_eq!(
            tree.attach(999, (10, 6), (21, 1), false),
            Err(MountError::InvalidValue)
        );
        assert_eq!(tree.len(), 2);
        assert_eq!(tree.child_mount(999, (10, 6)), None);

        assert_eq!(
            tree.move_node(child, 999, (10, 6)),
            Err(MountError::InvalidValue)
        );
        assert_eq!(tree.child_mount(root, (10, 5)), Some(child));
        assert_eq!(tree.node(child).unwrap().parent_id, root);
    }

    #[test]
    fn listmount_decodes_req_and_paginates_forward_and_reverse() {
        let mut tree = MountTree::new();
        let root = tree.set_root((10, 2)).unwrap();
        let c1 = tree.attach(root, (10, 5), (20, 1), false).unwrap().0;
        let c2 = tree.attach(root, (10, 6), (21, 1), false).unwrap().0;
        let g1 = tree.attach(c1, (20, 7), (22, 1), false).unwrap().0;

        let mut raw = [0u8; MNT_ID_REQ_SIZE_VER1];
        raw[0..4].copy_from_slice(&(MNT_ID_REQ_SIZE_VER0 as u32).to_le_bytes());
        raw[8..16].copy_from_slice(&LSMT_ROOT.to_le_bytes());
        let req = MntIdReq::decode_le(&raw).unwrap();
        assert_eq!(
            tree.list_mounts(&req, 0, 16).unwrap(),
            Some(alloc::vec![root, c1, c2, g1])
        );
        assert_eq!(
            tree.list_mounts(&req, LISTMOUNT_REVERSE, 2).unwrap(),
            Some(alloc::vec![g1, c2])
        );

        let cur = MntIdReq {
            size: MNT_ID_REQ_SIZE_VER0 as u32,
            mnt_id: root,
            param: c1,
            mnt_ns_id: 0,
        };
        assert_eq!(tree.list_mounts(&cur, 0, 8).unwrap(), Some(alloc::vec![c2]));
        assert_eq!(
            tree.list_mounts(&MntIdReq { mnt_id: 999, ..cur }, 0, 8)
                .unwrap(),
            None
        );
        assert_eq!(
            tree.list_mounts(&req, 0x2, 8),
            Err(MountError::InvalidValue)
        );
        raw[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(MntIdReq::decode_le(&raw), Err(MountError::InvalidValue));
    }

    #[test]
    fn stacked_mount_security_keys_isolate_locks_remount_and_remove() {
        use crate::{MNT_LOCK_NOEXEC, MNT_LOCK_NOSUID, MountFlags, MountSecurityTable};

        let mut sec = MountSecurityTable::new();
        let lower_root = (20, 1);
        let upper_root = (30, 1);

        sec.record_mount(lower_root, MountFlags::MS_NOSUID, true)
            .unwrap();
        sec.record_mount(upper_root, MountFlags::MS_NOEXEC, true)
            .unwrap();

        let (_, lower_locked) = sec.get(lower_root).unwrap();
        let (_, upper_locked) = sec.get(upper_root).unwrap();
        assert_ne!(lower_locked & MNT_LOCK_NOSUID, 0);
        assert_eq!(lower_locked & MNT_LOCK_NOEXEC, 0);
        assert_ne!(upper_locked & MNT_LOCK_NOSUID, 0);
        assert_ne!(upper_locked & MNT_LOCK_NOEXEC, 0);

        // Remounting upper mount cannot clear its locked MS_NOEXEC.
        assert_eq!(
            sec.remount(upper_root, MountFlags::MS_NOSUID, true, true),
            Err(MountError::LockedFlagViolation)
        );
        // Remounting lower mount with MS_NOSUID|MS_RDONLY succeeds without touching upper.
        assert_eq!(
            sec.remount(
                lower_root,
                MountFlags::MS_NOSUID | MountFlags::MS_RDONLY,
                true,
                true
            ),
            Ok(MountFlags::MS_NOSUID | MountFlags::MS_RDONLY)
        );
        assert!(sec.is_noexec(upper_root));
        assert!(!sec.is_noexec(lower_root));

        // Removing upper mount leaves lower mount's lock state intact.
        sec.remove(upper_root);
        assert!(sec.get(upper_root).is_none());
        assert_ne!(sec.get(lower_root).unwrap().1 & MNT_LOCK_NOSUID, 0);
    }

    #[test]
    fn subdir_recursive_bind_preserves_child_mounts_without_double_rebase() {
        let mut ns = MountMap::new();
        ns.set_root((1, 2), alloc::string::String::from("root"))
            .unwrap();
        let etc_mp = (1, 10);
        let mid_mp = (1, 11);
        let var_mp = (1, 12);
        let mid_meta = MountMetaEntry {
            mount_point: alloc::string::String::from("/etc/machine-id"),
            fstype: alloc::string::String::from("tmpfs"),
            source: alloc::string::String::from("tmpfs"),
            fs_id: 2,
            read_only: false,
            noexec: false,
        };
        let var_meta = MountMetaEntry {
            mount_point: alloc::string::String::from("/var/log"),
            fs_id: 3,
            ..mid_meta.clone()
        };
        ns.attach_with_meta(
            ROOT_MOUNT_ID,
            mid_mp,
            (2, 1),
            alloc::string::String::from("mid"),
            false,
            Some(mid_meta),
        )
        .unwrap();
        ns.attach_with_meta(
            ROOT_MOUNT_ID,
            var_mp,
            (3, 1),
            alloc::string::String::from("var"),
            false,
            Some(var_meta),
        )
        .unwrap();
        let etc_meta = MountMetaEntry {
            mount_point: alloc::string::String::from("/etc"),
            fstype: alloc::string::String::from("ext4"),
            source: alloc::string::String::from("/dev/vda"),
            fs_id: 1,
            read_only: false,
            noexec: false,
        };
        let (etc_id, _) = ns
            .bind_from_with_path(
                ROOT_MOUNT_ID,
                ROOT_MOUNT_ID,
                etc_mp,
                etc_mp,
                alloc::string::String::from("etc"),
                true,
                Some(etc_meta),
                Some("/etc"),
                Clone::clone,
            )
            .unwrap();
        let cloned_mid = ns
            .tree
            .nodes
            .values()
            .find(|n| n.parent_id == etc_id && n.mp_key == mid_mp)
            .map(|n| n.id)
            .expect("machine-id cloned");
        assert_eq!(
            ns.meta.get(&cloned_mid).unwrap().mount_point,
            "/etc/machine-id"
        );
        assert!(
            !ns.tree
                .nodes
                .values()
                .any(|n| n.parent_id == etc_id && n.mp_key == var_mp)
        );
    }

    #[test]
    fn mount_map_tracks_per_mount_nosuid_across_bind_move_pivot() {
        let mut map: MountMap<&str> = MountMap::new();
        let root_id = map.set_root((1, 1), "root").expect("root");
        let (a_id, _) = map
            .attach(root_id, (1, 10), (2, 1), "a", false)
            .expect("attach a");
        assert!(!map.is_nosuid(a_id));
        assert!(map.set_nosuid(a_id, true));
        assert!(map.is_nosuid(a_id));

        // Bind-mount inherits nosuid from source mount node.
        let (b_id, _) = map
            .bind_from_with_path(
                a_id,
                root_id,
                (1, 20),
                (2, 1),
                "b",
                false,
                None,
                None,
                |x| *x,
            )
            .expect("bind b");
        assert!(map.is_nosuid(b_id));

        // Clearing nosuid on remount only affects that mount node, not its bind sibling.
        assert!(map.set_nosuid(a_id, false));
        assert!(!map.is_nosuid(a_id));
        assert!(map.is_nosuid(b_id));

        // move_mount preserves nosuid bit on the moved node.
        map.move_mount(b_id, root_id, (1, 30)).expect("move b");
        assert!(map.is_nosuid(b_id));

        // pivot_to_root moves the new root's nosuid bit onto ROOT_MOUNT_ID and evicts others.
        map.pivot_to_root(b_id).expect("pivot b");
        assert!(map.is_nosuid(ROOT_MOUNT_ID));
        assert!(!map.is_nosuid(a_id));

        // clone via map_values preserves nosuid.
        let cloned = map.map_values(|x| *x);
        assert!(cloned.is_nosuid(ROOT_MOUNT_ID));
    }

    #[test]
    fn clone_newns_cross_bind_preserves_nested_run_resolvconf_submounts() {
        let mut global = MountMap::new();
        let root = global.set_root((10, 2), "root").unwrap();
        global.set_meta(
            root,
            MountMetaEntry::new_fs("/", "root", "root", 10, false, false),
        );
        let run = global
            .attach_with_meta(
                root,
                (10, 6),
                (17, 1),
                "run",
                false,
                MountMetaEntry::from_fs_driver(Some("/run"), Some("tmpfs"), 17, false),
            )
            .unwrap()
            .0;
        let sub = global
            .attach_with_meta(
                run,
                (17, 42),
                (29, 1),
                "resolvconf_sub",
                false,
                MountMetaEntry::from_fs_driver(
                    Some("/run/resolvconf/sub"),
                    Some("tmpfs"),
                    29,
                    false,
                ),
            )
            .unwrap()
            .0;
        let other = global
            .attach_with_meta(
                run,
                (17, 77),
                (31, 1),
                "run_other",
                false,
                MountMetaEntry::from_fs_driver(Some("/run/other"), Some("tmpfs"), 31, false),
            )
            .unwrap()
            .0;

        // Simulate unshare(CLONE_NEWNS).
        let mut ns = global.map_values(|v| *v);
        // Simulate mount("/", "/run/systemd/mount-rootfs", MS_BIND | MS_REC).
        let (mr, _) = ns
            .bind_from_with_paths(
                root,
                run,
                (17, 99),
                (10, 2),
                "mr",
                true,
                Some(MountMetaEntry::new_bind("/run/systemd/mount-rootfs", 10)),
                Some("/"),
                Some("/run/systemd/mount-rootfs"),
                |v| *v,
            )
            .unwrap();
        let (mr_run, _) = ns.child(mr, (10, 6)).expect("mr/run cloned");
        assert_eq!(
            ns.meta(mr_run).unwrap().mount_point,
            "/run/systemd/mount-rootfs/run"
        );
        assert!(ns.child(mr_run, (17, 42)).is_some());

        // Simulate cross-path subdir recursive bind for ReadWritePaths=/run/resolvconf.
        let (rc_bind, _) = ns
            .bind_from_with_paths(
                run,
                mr_run,
                (17, 40),
                (17, 40),
                "resolvconf_bind",
                true,
                Some(MountMetaEntry::new_bind(
                    "/run/systemd/mount-rootfs/run/resolvconf",
                    17,
                )),
                Some("/run/resolvconf"),
                Some("/run/systemd/mount-rootfs/run/resolvconf"),
                |v| *v,
            )
            .unwrap();
        let (cloned_sub, _) = ns
            .child(rc_bind, (17, 42))
            .expect("nested /run/resolvconf/sub must clone on cross-path MS_BIND|MS_REC");
        assert_ne!(cloned_sub, sub);
        assert_eq!(
            ns.meta(cloned_sub).unwrap().mount_point,
            "/run/systemd/mount-rootfs/run/resolvconf/sub"
        );
        // Sibling /run/other must NOT be cloned under /run/resolvconf.
        assert!(ns.child(rc_bind, (17, 77)).is_none());
        assert_eq!(ns.child(run, (17, 77)).map(|(id, _)| id), Some(other));

        // Simulate pivot_to_root(mr): /run and /run/resolvconf/sub stay reachable.
        ns.pivot_to_root(mr).unwrap();
        let (new_run, _) = ns.child(ROOT_MOUNT_ID, (10, 6)).expect("/run after pivot");
        let (new_rc, _) = ns
            .child(new_run, (17, 40))
            .expect("/run/resolvconf bind after pivot");
        let (new_sub, _) = ns
            .child(new_rc, (17, 42))
            .expect("/run/resolvconf/sub after pivot");
        assert_eq!(ns.meta(new_run).unwrap().mount_point, "/run");
        assert_eq!(ns.meta(new_rc).unwrap().mount_point, "/run/resolvconf");
        assert_eq!(ns.meta(new_sub).unwrap().mount_point, "/run/resolvconf/sub");
    }

    #[test]
    fn nested_submount_parent_ids_and_mount_id_for_fs() {
        let mut global = MountMap::new();
        let root = global.set_root((10, 2), "root").unwrap();
        global.set_meta(
            root,
            MountMetaEntry::new_fs("/", "root", "root", 10, false, false),
        );
        let run = global
            .attach_with_meta(
                root,
                (10, 6),
                (17, 1),
                "run",
                false,
                MountMetaEntry::from_fs_driver(Some("/run"), Some("tmpfs"), 17, false),
            )
            .unwrap()
            .0;
        let run_parent = global.mount_id_for_fs(17).expect("/run mount id");
        assert_eq!(run_parent, run);
        let keys = global
            .attach_with_meta(
                run_parent,
                (17, 11),
                (21, 1),
                "keys",
                false,
                MountMetaEntry::from_fs_driver(Some("/run/keys"), Some("ramfs"), 21, false),
            )
            .unwrap()
            .0;
        let rc = global
            .attach_with_meta(
                run_parent,
                (17, 40),
                (22, 1),
                "resolvconf",
                false,
                MountMetaEntry::from_fs_driver(Some("/run/resolvconf"), Some("tmpfs"), 22, false),
            )
            .unwrap()
            .0;

        let records =
            global.project_records(|n, m| (n.id, n.parent_id, m.mount_point.clone()), |_| None);
        assert!(records.contains(&(root, 0, String::from("/"))));
        assert!(records.contains(&(run, root, String::from("/run"))));
        assert!(records.contains(&(keys, run, String::from("/run/keys"))));
        assert!(records.contains(&(rc, run, String::from("/run/resolvconf"))));
        assert_ne!(global.tree.node(keys).unwrap().parent_id, ROOT_MOUNT_ID);
        assert_ne!(global.tree.node(rc).unwrap().parent_id, ROOT_MOUNT_ID);
    }

    #[test]
    fn pivot_root_with_old_and_self_pivot_semantics() {
        assert_eq!(
            validate_pivot_root_paths("/", "/old"),
            Err(MountError::InvalidValue)
        );
        assert_eq!(
            validate_pivot_root_paths("rel", "rel/old"),
            Err(MountError::InvalidValue)
        );
        assert_eq!(
            validate_pivot_root_paths("/mnt", "/mnt2/old"),
            Err(MountError::InvalidValue)
        );
        assert_eq!(
            validate_pivot_root_paths("/run/systemd/mount-rootfs", "/run/systemd/mount-rootfs"),
            Ok(None)
        );
        assert_eq!(
            validate_pivot_root_paths(
                "/run/systemd/mount-rootfs/",
                "/run/systemd/mount-rootfs/oldroot/"
            ),
            Ok(Some(String::from("/oldroot")))
        );

        let mut ns = MountMap::new();
        let root = ns.set_root((10, 2), "old_root").unwrap();
        ns.set_meta(
            root,
            MountMetaEntry::new_fs("/", "ext4", "/dev/vda", 10, false, false),
        );
        let run = ns
            .attach_with_meta(
                root,
                (10, 6),
                (17, 1),
                "run",
                false,
                MountMetaEntry::from_fs_driver(Some("/run"), Some("tmpfs"), 17, false),
            )
            .unwrap()
            .0;
        let (mr, _) = ns
            .bind_from_with_paths(
                root,
                run,
                (17, 99),
                (10, 2),
                "new_root",
                true,
                Some(MountMetaEntry::new_bind("/run/systemd/mount-rootfs", 10)),
                Some("/"),
                Some("/run/systemd/mount-rootfs"),
                |v| *v,
            )
            .unwrap();
        let (mr_run, _) = ns.child(mr, (10, 6)).expect("mr/run");

        // Pivot with put_old directly under new_root.
        let _ = ns
            .pivot_root_with_old(mr, Some((mr, (10, 500), "/oldroot")))
            .unwrap();
        assert!(!ns.has_self_pivot_old_root());
        assert!(!ns.pop_self_pivot_old_root((10, 2)));
        assert_eq!(ns.meta(ROOT_MOUNT_ID).unwrap().mount_point, "/");
        assert_eq!(
            ns.child(ROOT_MOUNT_ID, (10, 6)).map(|(id, _)| id),
            Some(mr_run)
        );
        let (old_id, old_val) = ns
            .child(ROOT_MOUNT_ID, (10, 500))
            .expect("old_root attached");
        assert_eq!(*old_val, "old_root");
        assert_eq!(ns.meta(old_id).unwrap().mount_point, "/oldroot");
        // Unmounting /oldroot succeeds cleanly.
        let removed = ns.remove_by_mp_or_root((10, 500));
        assert_eq!(removed, alloc::vec!["old_root"]);

        // Self-pivot (pivot_root(".", ".")) leaves new root without cycle and
        // arms a one-shot stacked old-root detach marker on ROOT_MOUNT_ID.
        let mut ns2 = MountMap::new();
        let r2 = ns2.set_root((10, 2), "r2").unwrap();
        let m2 = ns2.attach(r2, (10, 7), (20, 1), "m2", false).unwrap().0;
        ns2.pivot_root_with_old(m2, None).unwrap();
        assert_eq!(ns2.len(), 1);
        assert_eq!(ns2.tree.node(ROOT_MOUNT_ID).unwrap().root_key, (20, 1));
        assert!(ns2.has_self_pivot_old_root());
        assert!(!ns2.pop_self_pivot_old_root((99, 99)));
        assert!(ns2.has_self_pivot_old_root());
        let projected = ns2.map_values(|v| *v);
        assert!(projected.has_self_pivot_old_root());
        assert!(ns2.pop_self_pivot_old_root((20, 1)));
        assert!(!ns2.has_self_pivot_old_root());
        assert!(!ns2.pop_self_pivot_old_root((20, 1)));
    }

    #[test]
    fn cloned_mount_ns_isolates_security_ro_and_preserves_bind_fstype() {
        let mut parent = MountMap::new();
        let root_key = (10, 2);
        let store_key = (10, 50);
        let root = parent.set_root(root_key, "root").unwrap();
        parent.set_meta(
            root,
            MountMetaEntry::new_fs("/", "ext4", "/dev/vda1", 10, false, false),
        );
        parent
            .record_security(root_key, MountFlags::empty(), false)
            .unwrap();

        // Bind-mount /nix/store inheriting backing fstype/source instead of "bind".
        let (store_id, _) = parent
            .bind_from_with_paths(
                root,
                root,
                store_key,
                store_key,
                "store",
                false,
                Some(MountMetaEntry::new_bind("/nix/store", 10)),
                Some("/nix/store"),
                Some("/nix/store"),
                |v| *v,
            )
            .unwrap();
        let store_meta = parent.meta(store_id).unwrap();
        assert_eq!(store_meta.fstype, "ext4");
        assert_eq!(store_meta.source, "/dev/vda1");

        // Fork child mount namespace (CLONE_NEWNS).
        let mut child = parent.clone();
        assert_eq!(child.get_security(root_key), Some((MountFlags::empty(), 0)));

        // Remounting root and /nix/store MS_RDONLY in child must not leak to parent.
        let ro_req = MountFlags::MS_REMOUNT | MountFlags::MS_RDONLY;
        child
            .remount_security(root_key, ro_req, true, false)
            .unwrap();
        child.set_read_only(root, true);
        child
            .remount_security(store_key, ro_req | MountFlags::MS_BIND, true, false)
            .unwrap();
        child.set_read_only(store_id, true);

        assert!(child.is_read_only(root));
        assert!(child.is_read_only(store_id));
        assert!(child.meta(root).unwrap().read_only);
        assert!(child.meta(store_id).unwrap().read_only);
        assert!(
            child
                .get_security(root_key)
                .unwrap()
                .0
                .contains(MountFlags::MS_RDONLY)
        );

        assert!(!parent.is_read_only(root));
        assert!(!parent.is_read_only(store_id));
        assert!(!parent.meta(root).unwrap().read_only);
        assert!(!parent.meta(store_id).unwrap().read_only);
        assert_eq!(
            parent.get_security(root_key),
            Some((MountFlags::empty(), 0))
        );
        assert_eq!(parent.get_security(store_key), None);

        // Initial CLONE_NEWNS via VFS::snapshot_mounts() uses map_values: verify security
        // (including locked_mask) is copied and mutations remain isolated.
        let mut locked_parent = parent.clone();
        locked_parent
            .record_security(root_key, MountFlags::MS_NOSUID, true)
            .unwrap();
        let locked_before = locked_parent.get_security(root_key).unwrap();
        assert_ne!(locked_before.1, 0);
        let mut mapped = locked_parent.map_values(|v| alloc::string::String::from(*v));
        assert_eq!(mapped.get_security(root_key), Some(locked_before));
        mapped
            .remount_security(
                root_key,
                MountFlags::MS_REMOUNT | MountFlags::MS_NOSUID | MountFlags::MS_RDONLY,
                true,
                true,
            )
            .unwrap();
        assert!(
            mapped
                .get_security(root_key)
                .unwrap()
                .0
                .contains(MountFlags::MS_RDONLY)
        );
        assert_eq!(locked_parent.get_security(root_key), Some(locked_before));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_classify_mknod_mode_total_and_exact() {
        let mode: u32 = kani::any();
        let kind = classify_mknod_mode(mode);
        let ftype = mode & 0o170000;
        if ftype == 0 || ftype == 0o100000 {
            assert_eq!(kind, MknodKind::Regular);
        } else if ftype == 0o010000 || ftype == 0o140000 {
            assert_eq!(kind, MknodKind::SpecialNoop);
        } else if ftype == 0o020000 || ftype == 0o060000 {
            assert_eq!(kind, MknodKind::Device);
        } else {
            assert_eq!(kind, MknodKind::Invalid);
        }
    }

    #[kani::proof]
    fn kani_mount_tree_alloc_id_monotonic_and_nonzero() {
        let mut tree = MountTree::new();
        let start: u64 = kani::any();
        tree.next_id = start;
        match tree.alloc_id() {
            Ok(id) => {
                assert_ne!(id, 0);
                assert_eq!(id, start);
                assert_eq!(tree.next_id, id + 1);
            }
            Err(MountError::MountLimitExceeded) => {
                assert!(start == 0 || start == u64::MAX);
            }
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_mount_tree_rejects_root_move_and_pivot() {
        let mut tree = MountTree::new();
        let dst_parent: u64 = kani::any();
        let mp_fs: u64 = kani::any();
        let mp_ino: u64 = kani::any();
        assert_eq!(
            tree.move_node(ROOT_MOUNT_ID, dst_parent, (mp_fs, mp_ino)),
            Err(MountError::InvalidValue)
        );
        assert_eq!(
            tree.pivot_to_root(ROOT_MOUNT_ID),
            Err(MountError::InvalidValue)
        );
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_fallback_mount_point_is_absolute() {
        let idx: u8 = kani::any();
        let name = match idx % 6 {
            0 => Some("proc"),
            1 => Some("procfs"),
            2 => Some("sysfs"),
            3 => Some("devfs"),
            4 => Some("tmpfs"),
            _ => Some("ext4"),
        };
        if let Some(mp) = fallback_mount_point(name) {
            assert_eq!(mp.as_bytes()[0], b'/');
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_listmount_req_and_flags_contract() {
        let mut raw = [0u8; MNT_ID_REQ_SIZE_VER1];
        let size: u32 = kani::any();
        let spare: u32 = kani::any();
        let mnt_id: u64 = kani::any();
        let param: u64 = kani::any();
        let ns_id: u64 = kani::any();
        raw[0..4].copy_from_slice(&size.to_le_bytes());
        raw[4..8].copy_from_slice(&spare.to_le_bytes());
        raw[8..16].copy_from_slice(&mnt_id.to_le_bytes());
        raw[16..24].copy_from_slice(&param.to_le_bytes());
        raw[24..32].copy_from_slice(&ns_id.to_le_bytes());
        match MntIdReq::decode_le(&raw) {
            Ok(req) => {
                assert!(req.size as usize >= MNT_ID_REQ_SIZE_VER0);
                assert!(req.size as usize <= MNT_ID_REQ_SIZE_VER1);
                assert_eq!(spare, 0);
                assert_eq!(req.mnt_id, mnt_id);
                assert_eq!(req.param, param);
                if (req.size as usize) < MNT_ID_REQ_SIZE_VER1 {
                    assert_eq!(req.mnt_ns_id, 0);
                } else {
                    assert_eq!(req.mnt_ns_id, ns_id);
                }
            }
            Err(MountError::InvalidValue) => {}
            Err(_) => unreachable!(),
        }
    }
}
