//! Pure-safe Linux `mount(2)` flags, filesystem alias normalization, and ZFS
//! mount option validation and formatting.

#![cfg_attr(not(loom), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod new_mount;
pub use new_mount::*;
pub mod tree;
pub use tree::{
    LISTMOUNT_REVERSE, LSMT_ROOT, MAX_LISTMOUNT_NR, MNT_ID_REQ_SIZE_VER0, MNT_ID_REQ_SIZE_VER1,
    MknodKind, MntIdReq, MountMap, MountMetaEntry, MountNode, MountTree, ROOT_MOUNT_ID,
    classify_mknod_mode, encode_mnt_ids_le, fallback_mount_point, mnt_id_req_declared_len,
    rebase_mount_path, resolve_open_tree_abs_path, validate_pivot_root_paths,
};

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use bitflags::bitflags;
#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

bitflags! {
    /// Linux `mount(2)` flag bitmask.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct MountFlags: u64 {
        /// Mount read-only.
        const MS_RDONLY = 1;
        /// Ignore set-user-ID and set-group-ID bits.
        const MS_NOSUID = 2;
        /// Disallow access to device special files.
        const MS_NODEV = 4;
        /// Disallow program execution.
        const MS_NOEXEC = 8;
        /// Make writes synchronous.
        const MS_SYNCHRONOUS = 16;
        /// Remount an existing mount.
        const MS_REMOUNT = 32;
        /// Allow mandatory locks.
        const MS_MANDLOCK = 64;
        /// Make directory modifications synchronous.
        const MS_DIRSYNC = 128;
        /// Do not follow symlinks.
        const NOSYMFOLLOW = 256;
        /// Do not update access times.
        const MS_NOATIME = 1024;
        /// Do not update directory access times.
        const MS_NODIRATIME = 2048;
        /// Create a bind mount.
        const MS_BIND = 4096;
        /// Atomically move a subtree.
        const MS_MOVE = 8192;
        /// Apply propagation flag recursively.
        const MS_REC = 16384;
        /// Verbose mount errors (deprecated).
        const MS_VERBOSE = 32768;
        /// Suppress kernel messages.
        const MS_SILENT = 65536;
        /// Enable POSIX ACLs.
        const MS_POSIXACL = 1 << 16;
        /// Make mount unbindable.
        const MS_UNBINDABLE = 1 << 17;
        /// Make mount private.
        const MS_PRIVATE = 1 << 18;
        /// Make mount slave.
        const MS_SLAVE = 1 << 19;
        /// Make mount shared.
        const MS_SHARED = 1 << 20;
        /// Update access times relative to mtime/ctime.
        const MS_RELATIME = 1 << 21;
        /// Internal kernel mount.
        const MS_KERNMOUNT = 1 << 22;
        /// Maintain inode version numbers.
        const MS_I_VERSION = 1 << 23;
        /// Always update access times.
        const MS_STRICTATIME = 1 << 24;
        /// Lazy time updates.
        const MS_LAZYTIME = 1 << 25;
        /// Internal submount flag.
        const MS_SUBMOUNT = 1 << 26;
        /// Disable remote locking.
        const MS_NOREMOTELOCK = 1 << 27;
        /// Skip security label checks.
        const MS_NOSEC = 1 << 28;
        /// Internal born flag.
        const MS_BORN = 1 << 29;
        /// Internal active flag.
        const MS_ACTIVE = 1 << 30;
        /// Disallow unprivileged user mounts.
        const MS_NOUSER = 1 << 31;
    }
}

/// High-level operation derived from `mount(2)` flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountAction {
    /// Propagation-only update (`MS_REC`/`MS_PRIVATE`/`MS_SLAVE`/`MS_SHARED` without `MS_BIND`).
    NoopPropagation,
    /// Bind-mount source path onto mount point.
    Bind,
    /// Mount a filesystem driver.
    MountFs,
}

/// Hard cap on mount table entries preventing unbounded mount DoS (`CWE-400`).
pub const MAX_MOUNTS: usize = 1024;
/// `umount2(2)` force unmount flag (`MNT_FORCE`).
pub const MNT_FORCE: u32 = 0x1;
/// `umount2(2)` lazy detach flag (`MNT_DETACH`).
pub const MNT_DETACH: u32 = 0x2;
/// `umount2(2)` mark mount as expired (`MNT_EXPIRE`).
pub const MNT_EXPIRE: u32 = 0x4;
/// `umount2(2)` do not dereference final symlink (`UMOUNT_NOFOLLOW`).
pub const UMOUNT_NOFOLLOW: u32 = 0x8;
/// Valid bitmask accepted by `umount2(2)`.
pub const UMOUNT_VALID_FLAGS: u32 = MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW;

/// Validated `umount2(2)` execution plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UmountPlan {
    /// Skip blocking `fs.sync()` before detaching (`MNT_DETACH` or `MNT_FORCE`).
    pub skip_sync: bool,
    /// Do not follow a trailing symlink on the target path (`UMOUNT_NOFOLLOW`).
    pub nofollow: bool,
    /// Lazy detach requested (`MNT_DETACH`).
    pub detach: bool,
    /// Force unmount requested (`MNT_FORCE`).
    pub force: bool,
    /// Mark-expired requested (`MNT_EXPIRE`).
    pub expire: bool,
}

/// Validates Linux `umount2(2)` flags, rejecting unknown/negative bits and
/// invalid `MNT_EXPIRE | (MNT_FORCE | MNT_DETACH)` combinations.
pub const fn decode_umount_flags(flags: i32) -> Result<UmountPlan, MountError> {
    let bits = flags as u32;
    if (bits & !UMOUNT_VALID_FLAGS) != 0 {
        return Err(MountError::InvalidValue);
    }
    let force = (bits & MNT_FORCE) != 0;
    let detach = (bits & MNT_DETACH) != 0;
    let expire = (bits & MNT_EXPIRE) != 0;
    if expire && (force || detach) {
        return Err(MountError::InvalidValue);
    }
    Ok(UmountPlan {
        skip_sync: detach || force,
        nofollow: (bits & UMOUNT_NOFOLLOW) != 0,
        detach,
        force,
        expire,
    })
}
/// Linux `DEVPTS_SUPER_MAGIC` reported by `devpts` pseudo-filesystem.
pub const DEVPTS_MAGIC: u64 = 0x1CD1;
/// Maximum simultaneously allocated pseudo-terminal slots in `devpts`.
pub const DEVPTS_MAX_PTYS: u32 = 1024;
/// Linux `RAMFS_MAGIC` reported by bounded `ramfs` mounts (e.g. `/run/keys`).
pub const RAMFS_MAGIC: u64 = 0x8584_58F6;
/// Default byte ceiling for bounded `ramfs` mounts (16 MiB).
pub const RAMFS_DEFAULT_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Default inode ceiling for bounded `ramfs` mounts.
pub const RAMFS_MAX_INODES: u64 = 4096;
/// Locked read-only bit (`MNT_LOCK_READONLY`).
pub const MNT_LOCK_READONLY: u64 = 0x01;
/// Locked nosuid bit (`MNT_LOCK_NOSUID`).
pub const MNT_LOCK_NOSUID: u64 = 0x02;
/// Locked nodev bit (`MNT_LOCK_NODEV`).
pub const MNT_LOCK_NODEV: u64 = 0x04;
/// Locked noexec bit (`MNT_LOCK_NOEXEC`).
pub const MNT_LOCK_NOEXEC: u64 = 0x08;
/// Locked atime bit (`MNT_LOCK_ATIME`).
pub const MNT_LOCK_ATIME: u64 = 0x10;
/// Bitmask of all defined `MNT_LOCK_*` flags.
pub const MNT_LOCK_MASK: u64 =
    MNT_LOCK_READONLY | MNT_LOCK_NOSUID | MNT_LOCK_NODEV | MNT_LOCK_NOEXEC | MNT_LOCK_ATIME;

/// `open_tree(2)` clone flag (`OPEN_TREE_CLONE`).
pub const OPEN_TREE_CLONE: u32 = 1;
/// `open_tree(2)` close-on-exec flag (`O_CLOEXEC`).
pub const OPEN_TREE_CLOEXEC: u32 = 0o2_000_000;
/// `AT_SYMLINK_NOFOLLOW` bit for `open_tree(2)` and `mount_setattr(2)`.
pub const AT_SYMLINK_NOFOLLOW_RAW: u32 = 0x100;
/// `AT_NO_AUTOMOUNT` bit for `open_tree(2)` and `mount_setattr(2)`.
pub const AT_NO_AUTOMOUNT_RAW: u32 = 0x800;
/// `AT_EMPTY_PATH` bit for `open_tree(2)` and `mount_setattr(2)`.
pub const AT_EMPTY_PATH_RAW: u32 = 0x1000;
/// `AT_RECURSIVE` bit for `open_tree(2)` and `mount_setattr(2)`.
pub const AT_RECURSIVE_RAW: u32 = 0x8000;
/// Valid flag mask accepted by `open_tree(2)`.
pub const OPEN_TREE_VALID_FLAGS: u32 = OPEN_TREE_CLONE
    | OPEN_TREE_CLOEXEC
    | AT_SYMLINK_NOFOLLOW_RAW
    | AT_NO_AUTOMOUNT_RAW
    | AT_EMPTY_PATH_RAW
    | AT_RECURSIVE_RAW;

/// Minimum `struct mount_attr` size (`MOUNT_ATTR_SIZE_VER0`).
pub const MOUNT_ATTR_SIZE_VER0: usize = 32;
/// Maximum accepted extensible `struct mount_attr` size.
pub const MOUNT_ATTR_MAX_SIZE: usize = 256;
/// `MOUNT_ATTR_RDONLY`.
pub const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
/// `MOUNT_ATTR_NOSUID`.
pub const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
/// `MOUNT_ATTR_NODEV`.
pub const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;
/// `MOUNT_ATTR_NOEXEC`.
pub const MOUNT_ATTR_NOEXEC: u64 = 0x0000_0008;
/// `MOUNT_ATTR__ATIME` mask.
pub const MOUNT_ATTR_ATIME_MASK: u64 = 0x0000_0070;
/// `MOUNT_ATTR_RELATIME`.
pub const MOUNT_ATTR_RELATIME: u64 = 0x0000_0000;
/// `MOUNT_ATTR_NOATIME`.
pub const MOUNT_ATTR_NOATIME: u64 = 0x0000_0010;
/// `MOUNT_ATTR_STRICTATIME`.
pub const MOUNT_ATTR_STRICTATIME: u64 = 0x0000_0020;
/// `MOUNT_ATTR_NODIRATIME`.
pub const MOUNT_ATTR_NODIRATIME: u64 = 0x0000_0080;
/// `MOUNT_ATTR_IDMAP`.
pub const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
/// `MOUNT_ATTR_NOSYMFOLLOW`.
pub const MOUNT_ATTR_NOSYMFOLLOW: u64 = 0x0020_0000;
/// Valid `MOUNT_ATTR_*` bitmask supported by `mount_setattr(2)`.
pub const MOUNT_ATTR_VALID_MASK: u64 = MOUNT_ATTR_RDONLY
    | MOUNT_ATTR_NOSUID
    | MOUNT_ATTR_NODEV
    | MOUNT_ATTR_NOEXEC
    | MOUNT_ATTR_ATIME_MASK
    | MOUNT_ATTR_NODIRATIME
    | MOUNT_ATTR_IDMAP
    | MOUNT_ATTR_NOSYMFOLLOW;
/// Valid `flags` bitmask accepted by `mount_setattr(2)`.
pub const MOUNT_SETATTR_VALID_FLAGS: u32 =
    AT_SYMLINK_NOFOLLOW_RAW | AT_NO_AUTOMOUNT_RAW | AT_EMPTY_PATH_RAW | AT_RECURSIVE_RAW;

/// Error returned by ZFS mount option and mount-security validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountError {
    /// Caller lacks privilege for raw multi-device RAIDZ mount (`EACCES`).
    PermissionDenied,
    /// Invalid flag combination (`EINVAL`).
    InvalidValue,
    /// Disallowed option key passed in ZFS mount data (`EOPNOTSUPP`).
    OpNotSupported,
    /// Mount table reached [`MAX_MOUNTS`] (`ENOSPC`).
    MountLimitExceeded,
    /// Remount attempted to clear a locked security flag (`EPERM`).
    LockedFlagViolation,
    /// Bind mount would attach a directory onto itself or a descendant (`EINVAL`).
    BindCycle,
    /// Bounded `ramfs` byte or inode quota exhausted (`ENOSPC`).
    QuotaExceeded,
}

/// Error returned by pure-safe VFS mount-writability and directory DAC checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VfsAccessError {
    /// Target mount is read-only (`EROFS`).
    ReadOnlyFilesystem,
    /// Caller lacks POSIX `W_OK | X_OK` permission on parent directory (`EACCES`).
    PermissionDenied,
}

/// Rejects mutations on a read-only mount with [`VfsAccessError::ReadOnlyFilesystem`],
/// even for root (`euid == 0`) or callers holding `CAP_DAC_OVERRIDE`.
#[inline]
pub const fn check_mount_writable(read_only: bool) -> Result<(), VfsAccessError> {
    if read_only {
        Err(VfsAccessError::ReadOnlyFilesystem)
    } else {
        Ok(())
    }
}

/// Enforces POSIX directory mutation DAC (`W_OK | X_OK` on the parent directory).
///
/// Allows root (`euid == 0`) or callers holding `CAP_DAC_OVERRIDE`. Otherwise
/// checks owner bits (`0o300`) when `euid == dir_uid`, group bits (`0o030`) when
/// `egid == dir_gid` or `groups` contains `dir_gid`, and other bits (`0o003`)
/// otherwise.
pub fn check_dir_write_dac(
    dir_mode: u32,
    dir_uid: u32,
    dir_gid: u32,
    euid: u32,
    egid: u32,
    groups: &[u32],
    has_dac_override: bool,
) -> Result<(), VfsAccessError> {
    if euid == 0 || has_dac_override {
        return Ok(());
    }
    let required = if euid == dir_uid {
        0o300
    } else if egid == dir_gid || groups.contains(&dir_gid) {
        0o030
    } else {
        0o003
    };
    if (dir_mode & required) == required {
        Ok(())
    } else {
        Err(VfsAccessError::PermissionDenied)
    }
}

/// Returns effective mount flags after applying user-namespace security coercions.
///
/// Inside a user namespace Linux always forces `MS_NOSUID` on newly created
/// mounts instead of failing the mount syscall, and locks `MNT_LOCK_NOSUID`.
#[must_use]
pub const fn effective_mount_flags(flags: MountFlags, in_user_ns: bool) -> MountFlags {
    if in_user_ns {
        flags.union(MountFlags::MS_NOSUID)
    } else {
        flags
    }
}

/// Computes the `MNT_LOCK_*` bitmask locked when a mount is created inside a user namespace.
#[must_use]
pub const fn lock_mask_for_user_ns(flags: MountFlags, in_user_ns: bool) -> u64 {
    if !in_user_ns {
        return 0;
    }
    let mut locked = 0u64;
    if flags.contains(MountFlags::MS_RDONLY) {
        locked |= MNT_LOCK_READONLY;
    }
    if flags.contains(MountFlags::MS_NOSUID) {
        locked |= MNT_LOCK_NOSUID;
    }
    if flags.contains(MountFlags::MS_NODEV) {
        locked |= MNT_LOCK_NODEV;
    }
    if flags.contains(MountFlags::MS_NOEXEC) {
        locked |= MNT_LOCK_NOEXEC;
    }
    if flags.contains(MountFlags::MS_NOATIME) {
        locked |= MNT_LOCK_ATIME;
    }
    locked
}

/// Per-mount `(MountFlags, locked_mask)` security state table keyed by `(fs_id, inode_id)`.
#[derive(Clone, Debug, Default)]
pub struct MountSecurityTable {
    entries: BTreeMap<(u64, u64), (MountFlags, u64)>,
}

impl MountSecurityTable {
    /// Creates an empty [`MountSecurityTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Records effective flags and user-namespace locks for a mount point.
    pub fn record_mount(
        &mut self,
        key: (u64, u64),
        flags: MountFlags,
        in_user_ns: bool,
    ) -> Result<(), MountError> {
        if !self.entries.contains_key(&key) {
            validate_mount_table_insert(self.entries.len())?;
        }
        let effective = effective_mount_flags(flags, in_user_ns);
        let locked = lock_mask_for_user_ns(effective, in_user_ns);
        self.entries.insert(key, (effective, locked));
        Ok(())
    }

    /// Validates and applies a remount against the real stored `(flags, locked)` pair.
    ///
    /// When `key` has no recorded entry (for example an early boot mount), an
    /// in-user-ns remount fails closed as `(MS_NOSUID, MNT_LOCK_NOSUID)` while
    /// an initial-namespace remount starts from `(empty, 0)`.
    pub fn remount(
        &mut self,
        key: (u64, u64),
        requested: MountFlags,
        has_cap_sys_admin: bool,
        in_user_ns: bool,
    ) -> Result<MountFlags, MountError> {
        let (current, locked) = self.entries.get(&key).copied().unwrap_or(if in_user_ns {
            (MountFlags::MS_NOSUID, MNT_LOCK_NOSUID)
        } else {
            (MountFlags::empty(), 0)
        });
        validate_suid_remount(locked, current, requested, has_cap_sys_admin, in_user_ns)?;
        if !self.entries.contains_key(&key) {
            validate_mount_table_insert(self.entries.len())?;
        }
        let new_locked = locked | lock_mask_for_user_ns(requested, in_user_ns);
        self.entries.insert(key, (requested, new_locked));
        Ok(requested)
    }

    /// Returns stored `(MountFlags, locked_mask)` for `key`, if recorded.
    #[must_use]
    pub fn get(&self, key: (u64, u64)) -> Option<(MountFlags, u64)> {
        self.entries.get(&key).copied()
    }

    /// Returns `true` when `key` has `MS_NOSUID` set.
    #[must_use]
    pub fn is_nosuid(&self, key: (u64, u64)) -> bool {
        self.entries
            .get(&key)
            .is_some_and(|(f, _)| f.contains(MountFlags::MS_NOSUID))
    }

    /// Returns `true` when `key` has `MS_NOEXEC` set.
    #[must_use]
    pub fn is_noexec(&self, key: (u64, u64)) -> bool {
        self.entries
            .get(&key)
            .is_some_and(|(f, _)| f.contains(MountFlags::MS_NOEXEC))
    }

    /// Removes stored state for an unmounted `key`.
    pub fn remove(&mut self, key: (u64, u64)) {
        self.entries.remove(&key);
    }
}

/// Validates that inserting one more mount keeps the table within [`MAX_MOUNTS`].
pub const fn validate_mount_table_insert(current_count: usize) -> Result<(), MountError> {
    if current_count >= MAX_MOUNTS {
        Err(MountError::MountLimitExceeded)
    } else {
        Ok(())
    }
}

/// Enforces `MNT_LOCK_*` monotonicity on remount: once a security flag is
/// locked and set, clearing it on remount is forbidden.
pub const fn validate_remount_flags(
    locked: u64,
    current: MountFlags,
    requested: MountFlags,
) -> Result<(), MountError> {
    if (locked & MNT_LOCK_READONLY) != 0
        && current.contains(MountFlags::MS_RDONLY)
        && !requested.contains(MountFlags::MS_RDONLY)
    {
        return Err(MountError::LockedFlagViolation);
    }
    if (locked & MNT_LOCK_NOSUID) != 0
        && current.contains(MountFlags::MS_NOSUID)
        && !requested.contains(MountFlags::MS_NOSUID)
    {
        return Err(MountError::LockedFlagViolation);
    }
    if (locked & MNT_LOCK_NODEV) != 0
        && current.contains(MountFlags::MS_NODEV)
        && !requested.contains(MountFlags::MS_NODEV)
    {
        return Err(MountError::LockedFlagViolation);
    }
    if (locked & MNT_LOCK_NOEXEC) != 0
        && current.contains(MountFlags::MS_NOEXEC)
        && !requested.contains(MountFlags::MS_NOEXEC)
    {
        return Err(MountError::LockedFlagViolation);
    }
    if (locked & MNT_LOCK_ATIME) != 0
        && current.contains(MountFlags::MS_NOATIME)
        && !requested.contains(MountFlags::MS_NOATIME)
    {
        return Err(MountError::LockedFlagViolation);
    }
    Ok(())
}

/// Per-mount attributes tracked across `mount_setattr(2)` calls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MountAttrState {
    /// Active `MOUNT_ATTR_*` bits.
    pub attrs: u64,
    /// Irreversible `MNT_LOCK_*` bits enforced on updates.
    pub locked: u64,
    /// Propagation mode (`MS_PRIVATE`, `MS_SHARED`, `MS_SLAVE`, `MS_UNBINDABLE`).
    pub propagation: u64,
}

/// Bounded map of per-`(ns_id, fs_id)` [`MountAttrState`] records (`<= MAX_MOUNTS`).
#[derive(Clone, Debug, Default)]
pub struct MountAttrTable {
    entries: alloc::collections::BTreeMap<(u64, u64), MountAttrState>,
}

impl MountAttrTable {
    /// Creates an empty mount attribute table.
    pub const fn new() -> Self {
        Self {
            entries: alloc::collections::BTreeMap::new(),
        }
    }

    /// Validates and updates attributes for `(ns_id, fs_id)`, enforcing
    /// `MNT_LOCK_*` monotonicity and [`MAX_MOUNTS`] capacity.
    pub fn apply(
        &mut self,
        ns_id: u64,
        fs_id: u64,
        attr_set: u64,
        attr_clr: u64,
        propagation: u64,
        in_user_ns: bool,
    ) -> Result<MountAttrState, MountError> {
        let key = (ns_id, fs_id);
        if !self.entries.contains_key(&key) {
            validate_mount_table_insert(self.entries.len())?;
        }
        let mut state = self.entries.get(&key).copied().unwrap_or_default();
        let locked = if in_user_ns {
            state.locked | MNT_LOCK_READONLY | MNT_LOCK_NOSUID | MNT_LOCK_NODEV | MNT_LOCK_NOEXEC
        } else {
            state.locked
        };
        state.attrs = apply_mount_setattr(locked, state.attrs, attr_set, attr_clr)?;
        if in_user_ns {
            state.locked = locked;
        }
        if propagation != 0 {
            state.propagation = propagation;
        }
        self.entries.insert(key, state);
        Ok(state)
    }
}

/// Decodes and validates a raw little-endian `struct mount_attr` buffer.
pub fn decode_mount_attr(raw: &[u8], flags: u32) -> Result<(u64, u64, u64), MountError> {
    let size = raw.len();
    if !(MOUNT_ATTR_SIZE_VER0..=MOUNT_ATTR_MAX_SIZE).contains(&size) {
        return Err(MountError::InvalidValue);
    }
    if raw[MOUNT_ATTR_SIZE_VER0..].iter().any(|&b| b != 0) {
        return Err(MountError::InvalidValue);
    }
    let attr_set = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let attr_clr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let propagation = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    validate_mount_setattr_req(flags, size, attr_set, attr_clr, propagation)?;
    Ok((attr_set, attr_clr, propagation))
}

/// Validates `open_tree(2)` flags against [`OPEN_TREE_VALID_FLAGS`].
pub const fn validate_open_tree_flags(flags: u32) -> Result<(), MountError> {
    if (flags & !OPEN_TREE_VALID_FLAGS) != 0 {
        return Err(MountError::InvalidValue);
    }
    Ok(())
}

/// Validates `mount_setattr(2)` request flags, extensible struct size,
/// attribute masks, and propagation mode.
pub const fn validate_mount_setattr_req(
    flags: u32,
    struct_size: usize,
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
) -> Result<(), MountError> {
    if (flags & !MOUNT_SETATTR_VALID_FLAGS) != 0 {
        return Err(MountError::InvalidValue);
    }
    if struct_size < MOUNT_ATTR_SIZE_VER0 || struct_size > MOUNT_ATTR_MAX_SIZE {
        return Err(MountError::InvalidValue);
    }
    if ((attr_set | attr_clr) & !MOUNT_ATTR_VALID_MASK) != 0 {
        return Err(MountError::InvalidValue);
    }
    if ((attr_set | attr_clr) & MOUNT_ATTR_IDMAP) != 0 {
        return Err(MountError::OpNotSupported);
    }
    let set_atime = attr_set & MOUNT_ATTR_ATIME_MASK;
    if set_atime != MOUNT_ATTR_RELATIME
        && set_atime != MOUNT_ATTR_NOATIME
        && set_atime != MOUNT_ATTR_STRICTATIME
    {
        return Err(MountError::InvalidValue);
    }
    let prop_mask = MountFlags::MS_UNBINDABLE.bits()
        | MountFlags::MS_PRIVATE.bits()
        | MountFlags::MS_SLAVE.bits()
        | MountFlags::MS_SHARED.bits();
    if propagation != 0 && ((propagation & !prop_mask) != 0 || propagation.count_ones() != 1) {
        return Err(MountError::InvalidValue);
    }
    Ok(())
}

pub(crate) const fn mount_attr_to_flags(attrs: u64) -> MountFlags {
    let mut bits = 0u64;
    if (attrs & MOUNT_ATTR_RDONLY) != 0 {
        bits |= MountFlags::MS_RDONLY.bits();
    }
    if (attrs & MOUNT_ATTR_NOSUID) != 0 {
        bits |= MountFlags::MS_NOSUID.bits();
    }
    if (attrs & MOUNT_ATTR_NODEV) != 0 {
        bits |= MountFlags::MS_NODEV.bits();
    }
    if (attrs & MOUNT_ATTR_NOEXEC) != 0 {
        bits |= MountFlags::MS_NOEXEC.bits();
    }
    if (attrs & MOUNT_ATTR_ATIME_MASK) == MOUNT_ATTR_NOATIME {
        bits |= MountFlags::MS_NOATIME.bits();
    }
    if (attrs & MOUNT_ATTR_NODIRATIME) != 0 {
        bits |= MountFlags::MS_NODIRATIME.bits();
    }
    if (attrs & MOUNT_ATTR_NOSYMFOLLOW) != 0 {
        bits |= MountFlags::NOSYMFOLLOW.bits();
    }
    MountFlags::from_bits_truncate(bits)
}

/// Applies `attr_clr` / `attr_set` onto `current_attrs` while enforcing
/// `MNT_LOCK_*` monotonicity (locked security bits can never be cleared).
pub const fn apply_mount_setattr(
    locked: u64,
    current_attrs: u64,
    attr_set: u64,
    attr_clr: u64,
) -> Result<u64, MountError> {
    let next = (current_attrs & !attr_clr) | attr_set;
    let cur_flags = mount_attr_to_flags(current_attrs);
    let next_flags = mount_attr_to_flags(next);
    if let Err(err) = validate_remount_flags(locked, cur_flags, next_flags) {
        return Err(err);
    }
    Ok(next)
}

/// Returns `true` when `fs_type` should be ignored on `MS_REMOUNT` (`NULL`, `""`, or `"none"`).
#[must_use]
pub fn is_remount_fstype_agnostic(fs_type: Option<&str>) -> bool {
    matches!(fs_type, None | Some("") | Some("none"))
}

/// Returns `true` when a mount with `flags` is permitted to enable SUID semantics.
///
/// Mounts carrying `MS_NOSUID` are always permitted. Clearing `MS_NOSUID` (for
/// example NixOS `run-wrappers.mount` needed by `UsePAM = true`) requires
/// `CAP_SYS_ADMIN` in the initial user namespace.
#[must_use]
pub const fn allows_suid_mount(
    flags: MountFlags,
    has_cap_sys_admin: bool,
    in_user_ns: bool,
) -> bool {
    flags.contains(MountFlags::MS_NOSUID) || (has_cap_sys_admin && !in_user_ns)
}

/// Validates a remount request against both `MNT_LOCK_*` monotonicity and
/// privilege requirements for clearing `MS_NOSUID`.
pub const fn validate_suid_remount(
    locked: u64,
    current: MountFlags,
    requested: MountFlags,
    has_cap_sys_admin: bool,
    in_user_ns: bool,
) -> Result<(), MountError> {
    if let Err(err) = validate_remount_flags(locked, current, requested) {
        return Err(err);
    }
    if current.contains(MountFlags::MS_NOSUID)
        && !requested.contains(MountFlags::MS_NOSUID)
        && !(has_cap_sys_admin && !in_user_ns)
    {
        return Err(MountError::PermissionDenied);
    }
    Ok(())
}

/// Bounded byte and inode accounting state for quota-capped `ramfs` mounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RamfsQuota {
    max_bytes: u64,
    used_bytes: u64,
    max_inodes: u64,
    used_inodes: u64,
}

impl RamfsQuota {
    /// Creates a new empty quota tracker bounded by `max_bytes` and `max_inodes`.
    #[must_use]
    pub const fn new(max_bytes: u64, max_inodes: u64) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            max_inodes,
            used_inodes: 0,
        }
    }

    /// Creates a tracker configured with [`RAMFS_DEFAULT_MAX_BYTES`] and [`RAMFS_MAX_INODES`].
    #[must_use]
    pub const fn default_bounded() -> Self {
        Self::new(RAMFS_DEFAULT_MAX_BYTES, RAMFS_MAX_INODES)
    }

    /// Attempts to reserve `bytes`, failing with [`MountError::QuotaExceeded`]
    /// on overflow or cap violation.
    pub const fn try_alloc_bytes(&mut self, bytes: u64) -> Result<(), MountError> {
        let Some(next) = self.used_bytes.checked_add(bytes) else {
            return Err(MountError::QuotaExceeded);
        };
        if next > self.max_bytes {
            return Err(MountError::QuotaExceeded);
        }
        self.used_bytes = next;
        Ok(())
    }

    /// Releases up to `bytes` of accounted memory (saturating at zero).
    pub const fn free_bytes(&mut self, bytes: u64) {
        self.used_bytes = self.used_bytes.saturating_sub(bytes);
    }

    /// Attempts to reserve one inode slot within `max_inodes`.
    pub const fn try_alloc_inode(&mut self) -> Result<(), MountError> {
        let Some(next) = self.used_inodes.checked_add(1) else {
            return Err(MountError::QuotaExceeded);
        };
        if next > self.max_inodes {
            return Err(MountError::QuotaExceeded);
        }
        self.used_inodes = next;
        Ok(())
    }

    /// Releases one accounted inode slot (saturating at zero).
    pub const fn free_inode(&mut self) {
        self.used_inodes = self.used_inodes.saturating_sub(1);
    }

    /// Returns currently reserved bytes.
    #[must_use]
    pub const fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    /// Returns currently reserved inodes.
    #[must_use]
    pub const fn used_inodes(&self) -> u64 {
        self.used_inodes
    }
}

/// Lock-free atomic quota tracker for concurrent bounded `ramfs` operations.
pub struct AtomicRamfsQuota {
    max_bytes: u64,
    used_bytes: AtomicU64,
    max_inodes: u64,
    used_inodes: AtomicU64,
}

impl AtomicRamfsQuota {
    /// Creates an empty atomic quota tracker bounded by `max_bytes` and `max_inodes`.
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new(max_bytes: u64, max_inodes: u64) -> Self {
        Self {
            max_bytes,
            used_bytes: AtomicU64::new(0),
            max_inodes,
            used_inodes: AtomicU64::new(0),
        }
    }

    /// Creates an empty atomic quota tracker bounded by `max_bytes` and `max_inodes`.
    #[cfg(loom)]
    #[must_use]
    pub fn new(max_bytes: u64, max_inodes: u64) -> Self {
        Self {
            max_bytes,
            used_bytes: AtomicU64::new(0),
            max_inodes,
            used_inodes: AtomicU64::new(0),
        }
    }

    /// Returns the configured byte quota ceiling.
    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Returns the configured inode quota ceiling.
    #[must_use]
    pub const fn max_inodes(&self) -> u64 {
        self.max_inodes
    }

    /// Atomically reserves `bytes`, rejecting overflow or cap overrun.
    pub fn try_alloc_bytes(&self, bytes: u64) -> Result<(), MountError> {
        let mut cur = self.used_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(bytes).ok_or(MountError::QuotaExceeded)?;
            if next > self.max_bytes {
                return Err(MountError::QuotaExceeded);
            }
            match self.used_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically releases up to `bytes` (saturating at zero).
    pub fn free_bytes(&self, bytes: u64) {
        let mut cur = self.used_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(bytes);
            match self.used_bytes.compare_exchange_weak(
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

    /// Atomically reserves one inode slot within `max_inodes`.
    pub fn try_alloc_inode(&self) -> Result<(), MountError> {
        let mut cur = self.used_inodes.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(1).ok_or(MountError::QuotaExceeded)?;
            if next > self.max_inodes {
                return Err(MountError::QuotaExceeded);
            }
            match self.used_inodes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically releases one inode slot (saturating at zero).
    pub fn free_inode(&self) {
        let mut cur = self.used_inodes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(1);
            match self.used_inodes.compare_exchange_weak(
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

    /// Returns currently reserved bytes.
    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        self.used_bytes.load(Ordering::Acquire)
    }

    /// Returns currently reserved inodes.
    #[must_use]
    pub fn used_inodes(&self) -> u64 {
        self.used_inodes.load(Ordering::Acquire)
    }
}

/// Detects whether bind-mounting `src_path` onto `dst_path` would create a
/// self-bind or parent-onto-descendant cycle (normalizing trailing slashes).
#[must_use]
pub fn would_create_bind_cycle(src_path: &str, dst_path: &str) -> bool {
    if src_path.is_empty() || dst_path.is_empty() {
        return false;
    }
    let src = src_path.trim_end_matches('/');
    let dst = dst_path.trim_end_matches('/');
    if src.is_empty() {
        return dst_path.starts_with('/');
    }
    if src == dst {
        return true;
    }
    if let Some(rest) = dst.strip_prefix(src) {
        return rest.starts_with('/');
    }
    false
}

/// Classifies `mount(2)` flags into a [`MountAction`].
#[must_use]
pub const fn classify_mount_flags(flags: MountFlags) -> MountAction {
    if flags.contains(MountFlags::MS_BIND) {
        MountAction::Bind
    } else if flags.intersects(
        MountFlags::MS_REC
            .union(MountFlags::MS_PRIVATE)
            .union(MountFlags::MS_SLAVE)
            .union(MountFlags::MS_SHARED),
    ) {
        MountAction::NoopPropagation
    } else {
        MountAction::MountFs
    }
}

/// Maps common Linux filesystem aliases onto Elysia VFS driver names.
#[must_use]
pub fn normalize_fs_name(name: &str) -> &str {
    match name {
        "proc" => "procfs",
        "devtmpfs" => "devfs",
        "devpts" => "devpts",
        "ramfs" => "ramfs",
        "sysfs" => "sysfs",
        "cgroup2" => "cgroupfs",
        "ext4" => "ext4fs",
        "vfat" | "fat" | "fat32" | "fat16" | "msdos" => "fat32fs",
        "squashfs" => "squashfs",
        "overlayfs" => "overlay",
        s => s,
    }
}

/// Resolves a normalized filesystem name onto the registered VFS driver name
/// (mapping bounded `ramfs` onto `tmpfs`).
#[must_use]
pub fn resolve_driver_name(name: &str) -> &str {
    match normalize_fs_name(name) {
        "ramfs" => "tmpfs",
        other => other,
    }
}

/// Validates and assembles canonical ZFS mount options from `dev_name`, flags,
/// namespace status, and raw mount `data`.
pub fn format_zfs_mount_options(
    dev_name: Option<&str>,
    data: &str,
    read_only: bool,
    in_user_ns: bool,
) -> Result<Option<String>, MountError> {
    let source = dev_name.filter(|s| s.starts_with("raidz:"));
    if source.is_some() {
        if in_user_ns {
            return Err(MountError::PermissionDenied);
        }
        if !read_only {
            return Err(MountError::InvalidValue);
        }
    }
    if data
        .split(',')
        .any(|opt| opt.starts_with("raidz:") || opt == "ro")
    {
        return Err(MountError::OpNotSupported);
    }
    let assembled = match (source, read_only, data.is_empty()) {
        (Some(src), true, true) => format!("{src},ro"),
        (Some(src), true, false) => format!("{src},ro,{data}"),
        (Some(src), false, true) => String::from(src),
        (Some(src), false, false) => format!("{src},{data}"),
        (None, true, true) => String::from("ro"),
        (None, true, false) => format!("ro,{data}"),
        (None, false, _) => String::from(data),
    };
    Ok((!assembled.is_empty()).then_some(assembled))
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn classify_and_normalize() {
        assert_eq!(
            classify_mount_flags(MountFlags::MS_BIND | MountFlags::MS_REC),
            MountAction::Bind
        );
        assert_eq!(
            classify_mount_flags(MountFlags::MS_PRIVATE | MountFlags::MS_REC),
            MountAction::NoopPropagation
        );
        assert_eq!(
            classify_mount_flags(MountFlags::MS_RDONLY),
            MountAction::MountFs
        );
        assert_eq!(normalize_fs_name("proc"), "procfs");
        assert_eq!(normalize_fs_name("devtmpfs"), "devfs");
        assert_eq!(normalize_fs_name("cgroup2"), "cgroupfs");
        assert_eq!(normalize_fs_name("ext4"), "ext4fs");
        assert_eq!(normalize_fs_name("vfat"), "fat32fs");
        assert_eq!(normalize_fs_name("fat"), "fat32fs");
        assert_eq!(normalize_fs_name("fat32"), "fat32fs");
        assert_eq!(normalize_fs_name("fat16"), "fat32fs");
        assert_eq!(normalize_fs_name("msdos"), "fat32fs");
        assert_eq!(normalize_fs_name("overlayfs"), "overlay");
        assert_eq!(normalize_fs_name("devpts"), "devpts");
        assert_eq!(normalize_fs_name("ramfs"), "ramfs");
        assert_eq!(normalize_fs_name("zfs"), "zfs");
    }

    #[test]
    fn remount_fstype_suid_and_ramfs_quota() {
        assert!(is_remount_fstype_agnostic(None));
        assert!(is_remount_fstype_agnostic(Some("")));
        assert!(is_remount_fstype_agnostic(Some("none")));
        assert!(!is_remount_fstype_agnostic(Some("tmpfs")));
        assert!(!is_remount_fstype_agnostic(Some("ext4")));

        assert!(allows_suid_mount(MountFlags::MS_NOSUID, false, true));
        assert!(allows_suid_mount(MountFlags::empty(), true, false));
        assert!(!allows_suid_mount(MountFlags::empty(), false, false));
        assert!(!allows_suid_mount(MountFlags::empty(), true, true));

        assert_eq!(
            validate_suid_remount(0, MountFlags::MS_NOSUID, MountFlags::empty(), true, false),
            Ok(())
        );
        assert_eq!(
            validate_suid_remount(0, MountFlags::MS_NOSUID, MountFlags::empty(), false, false),
            Err(MountError::PermissionDenied)
        );
        assert_eq!(
            validate_suid_remount(0, MountFlags::MS_NOSUID, MountFlags::empty(), true, true),
            Err(MountError::PermissionDenied)
        );
        assert_eq!(
            validate_suid_remount(
                MNT_LOCK_NOSUID,
                MountFlags::MS_NOSUID,
                MountFlags::empty(),
                true,
                false
            ),
            Err(MountError::LockedFlagViolation)
        );

        let mut q = RamfsQuota::new(100, 2);
        assert_eq!(q.try_alloc_bytes(60), Ok(()));
        assert_eq!(q.try_alloc_bytes(41), Err(MountError::QuotaExceeded));
        assert_eq!(q.try_alloc_bytes(u64::MAX), Err(MountError::QuotaExceeded));
        assert_eq!(q.used_bytes(), 60);
        q.free_bytes(80);
        assert_eq!(q.used_bytes(), 0);
        assert_eq!(q.try_alloc_inode(), Ok(()));
        assert_eq!(q.try_alloc_inode(), Ok(()));
        assert_eq!(q.try_alloc_inode(), Err(MountError::QuotaExceeded));
        q.free_inode();
        q.free_inode();
        q.free_inode();
        assert_eq!(q.used_inodes(), 0);

        let aq = AtomicRamfsQuota::new(64, 1);
        assert_eq!(aq.try_alloc_bytes(40), Ok(()));
        assert_eq!(aq.try_alloc_bytes(25), Err(MountError::QuotaExceeded));
        aq.free_bytes(40);
        assert_eq!(aq.used_bytes(), 0);
        assert_eq!(aq.try_alloc_inode(), Ok(()));
        assert_eq!(aq.try_alloc_inode(), Err(MountError::QuotaExceeded));
        aq.free_inode();
        assert_eq!(aq.used_inodes(), 0);
    }

    #[test]
    fn mount_security_table_enforces_locked_nosuid_even_for_cap_sys_admin() {
        let mut tbl = MountSecurityTable::new();
        let key = (7, 42);
        let init_flags = MountFlags::MS_NOSUID | MountFlags::MS_NOEXEC;
        tbl.record_mount(key, init_flags, true)
            .expect("record userns mount");
        assert!(tbl.is_nosuid(key));
        assert!(tbl.is_noexec(key));
        assert_eq!(
            tbl.get(key).expect("entry").1,
            MNT_LOCK_NOSUID | MNT_LOCK_NOEXEC
        );
        // Even CAP_SYS_ADMIN in init user-ns cannot clear a locked MNT_LOCK_NOSUID bit.
        assert_eq!(
            tbl.remount(key, MountFlags::MS_NOEXEC, true, false),
            Err(MountError::LockedFlagViolation)
        );
        assert!(tbl.is_nosuid(key));
        // Adding MS_RDONLY while preserving locked bits succeeds and updates stored flags.
        let updated = tbl
            .remount(key, init_flags | MountFlags::MS_RDONLY, true, false)
            .expect("tighten remount");
        assert!(updated.contains(MountFlags::MS_RDONLY));
        assert!(tbl.is_nosuid(key));

        // Unlocked init-ns mount allows CAP_SYS_ADMIN in init user-ns to clear MS_NOSUID.
        let key2 = (8, 1);
        tbl.record_mount(key2, MountFlags::MS_NOSUID, false)
            .expect("record init mount");
        assert_eq!(
            tbl.remount(key2, MountFlags::empty(), false, false),
            Err(MountError::PermissionDenied)
        );
        assert_eq!(
            tbl.remount(key2, MountFlags::empty(), true, false),
            Ok(MountFlags::empty())
        );
        assert!(!tbl.is_nosuid(key2));
        tbl.remove(key2);
        assert_eq!(tbl.get(key2), None);

        // Inside a user namespace, flags=0 (e.g. unprivileged overlay) succeeds
        // with MS_NOSUID forced and MNT_LOCK_NOSUID locked.
        let key3 = (9, 3);
        tbl.record_mount(key3, MountFlags::empty(), true)
            .expect("record userns overlay flags=0");
        assert!(tbl.is_nosuid(key3));
        assert_eq!(tbl.get(key3).expect("entry3").1, MNT_LOCK_NOSUID);
        assert_eq!(
            tbl.remount(key3, MountFlags::empty(), true, false),
            Err(MountError::LockedFlagViolation)
        );
    }

    #[test]
    fn zfs_mount_option_validation() {
        assert_eq!(
            format_zfs_mount_options(Some("raidz:/dev/a"), "", true, true),
            Err(MountError::PermissionDenied)
        );
        assert_eq!(
            format_zfs_mount_options(Some("raidz:/dev/a"), "", false, false),
            Err(MountError::InvalidValue)
        );
        assert_eq!(
            format_zfs_mount_options(None, "dataset=tank/fs,ro", true, false),
            Err(MountError::OpNotSupported)
        );
        assert_eq!(
            format_zfs_mount_options(None, "raidz:/dev/x", false, false),
            Err(MountError::OpNotSupported)
        );
        assert_eq!(
            format_zfs_mount_options(Some("raidz:/dev/a:/dev/b"), "dataset=tank/fs", true, false),
            Ok(Some(String::from("raidz:/dev/a:/dev/b,ro,dataset=tank/fs")))
        );
        assert_eq!(format_zfs_mount_options(None, "", false, false), Ok(None));
        assert_eq!(
            format_zfs_mount_options(None, "", true, false),
            Ok(Some(String::from("ro")))
        );
    }

    #[test]
    fn remount_lock_monotonicity_bind_cycle_and_limit() {
        assert_eq!(validate_mount_table_insert(MAX_MOUNTS - 1), Ok(()));
        assert_eq!(
            validate_mount_table_insert(MAX_MOUNTS),
            Err(MountError::MountLimitExceeded)
        );

        let cur = MountFlags::MS_RDONLY | MountFlags::MS_NOSUID | MountFlags::MS_NODEV;
        let locked = MNT_LOCK_READONLY | MNT_LOCK_NOSUID | MNT_LOCK_NODEV;
        assert_eq!(validate_remount_flags(locked, cur, cur), Ok(()));
        assert_eq!(
            validate_remount_flags(locked, cur, MountFlags::MS_RDONLY | MountFlags::MS_NOSUID),
            Err(MountError::LockedFlagViolation)
        );
        assert_eq!(
            validate_remount_flags(locked, cur, MountFlags::MS_NOSUID | MountFlags::MS_NODEV),
            Err(MountError::LockedFlagViolation)
        );
        // Tightening (adding NOEXEC) is always allowed.
        assert_eq!(
            validate_remount_flags(locked, cur, cur | MountFlags::MS_NOEXEC),
            Ok(())
        );

        assert!(would_create_bind_cycle("/a", "/a"));
        assert!(would_create_bind_cycle("/a", "/a/b"));
        assert!(would_create_bind_cycle("/a/", "/a/b/c"));
        assert!(would_create_bind_cycle("/", "/tmp"));
        assert!(!would_create_bind_cycle("", "/tmp"));
        assert!(!would_create_bind_cycle("/a", ""));
        assert!(!would_create_bind_cycle("/a", "/ab"));
        assert!(!would_create_bind_cycle("/a/b", "/a/c"));

        assert_eq!(
            validate_open_tree_flags(
                OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH_RAW | AT_NO_AUTOMOUNT_RAW
            ),
            Ok(())
        );
        assert_eq!(
            validate_open_tree_flags(0x10000),
            Err(MountError::InvalidValue)
        );
        assert_eq!(
            validate_mount_setattr_req(
                AT_EMPTY_PATH_RAW | AT_RECURSIVE_RAW,
                MOUNT_ATTR_SIZE_VER0,
                MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID,
                0,
                MountFlags::MS_PRIVATE.bits(),
            ),
            Ok(())
        );
        assert_eq!(
            validate_mount_setattr_req(0, MOUNT_ATTR_SIZE_VER0, MOUNT_ATTR_IDMAP, 0, 0),
            Err(MountError::OpNotSupported)
        );
        let mut idmap_raw = [0u8; MOUNT_ATTR_SIZE_VER0];
        idmap_raw[0..8].copy_from_slice(&MOUNT_ATTR_IDMAP.to_le_bytes());
        assert_eq!(
            decode_mount_attr(&idmap_raw, AT_EMPTY_PATH_RAW),
            Err(MountError::OpNotSupported)
        );
        assert_eq!(
            validate_mount_setattr_req(
                0,
                MOUNT_ATTR_SIZE_VER0,
                0,
                0,
                MountFlags::MS_PRIVATE.bits() | MountFlags::MS_SHARED.bits(),
            ),
            Err(MountError::InvalidValue)
        );
        assert_eq!(
            apply_mount_setattr(
                MNT_LOCK_READONLY | MNT_LOCK_NOEXEC,
                MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOEXEC,
                0,
                MOUNT_ATTR_RDONLY,
            ),
            Err(MountError::LockedFlagViolation)
        );
        assert_eq!(
            apply_mount_setattr(MNT_LOCK_READONLY, MOUNT_ATTR_RDONLY, MOUNT_ATTR_NOSUID, 0,),
            Ok(MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID)
        );
    }

    #[test]
    fn umount_flags_decode_detach_force_nofollow_and_reject_invalid() {
        assert_eq!(
            decode_umount_flags(0),
            Ok(UmountPlan {
                skip_sync: false,
                nofollow: false,
                detach: false,
                force: false,
                expire: false,
            })
        );
        assert_eq!(
            decode_umount_flags((MNT_DETACH | UMOUNT_NOFOLLOW) as i32),
            Ok(UmountPlan {
                skip_sync: true,
                nofollow: true,
                detach: true,
                force: false,
                expire: false,
            })
        );
        assert_eq!(
            decode_umount_flags(MNT_FORCE as i32),
            Ok(UmountPlan {
                skip_sync: true,
                nofollow: false,
                detach: false,
                force: true,
                expire: false,
            })
        );
        assert_eq!(
            decode_umount_flags(MNT_EXPIRE as i32),
            Ok(UmountPlan {
                skip_sync: false,
                nofollow: false,
                detach: false,
                force: false,
                expire: true,
            })
        );
        assert_eq!(
            decode_umount_flags((MNT_EXPIRE | MNT_DETACH) as i32),
            Err(MountError::InvalidValue)
        );
        assert_eq!(
            decode_umount_flags((MNT_EXPIRE | MNT_FORCE) as i32),
            Err(MountError::InvalidValue)
        );
        assert_eq!(decode_umount_flags(-1), Err(MountError::InvalidValue));
        assert_eq!(decode_umount_flags(0x10), Err(MountError::InvalidValue));
    }

    #[test]
    fn vfs_access_ro_always_denies_even_root_and_cap() {
        assert_eq!(
            check_mount_writable(true),
            Err(VfsAccessError::ReadOnlyFilesystem)
        );
        assert_eq!(check_mount_writable(false), Ok(()));
    }

    #[test]
    fn vfs_access_dir_dac_posix_matrix() {
        let denied = Err(VfsAccessError::PermissionDenied);

        // Non-root uid=1000 without CAP_DAC_OVERRIDE cannot mutate 0755 root:root.
        assert_eq!(
            check_dir_write_dac(0o755, 0, 0, 1000, 1000, &[], false),
            denied
        );
        // Root and CAP_DAC_OVERRIDE bypass directory DAC (but never RO mount).
        assert_eq!(check_dir_write_dac(0o000, 0, 0, 0, 0, &[], false), Ok(()));
        assert_eq!(
            check_dir_write_dac(0o000, 0, 0, 1000, 1000, &[], true),
            Ok(())
        );

        // Owner class (0o300) takes precedence over group and other bits.
        assert_eq!(
            check_dir_write_dac(0o300, 1000, 2000, 1000, 9999, &[], false),
            Ok(())
        );
        assert_eq!(
            check_dir_write_dac(0o200, 1000, 2000, 1000, 9999, &[], false),
            denied
        );
        assert_eq!(
            check_dir_write_dac(0o100, 1000, 2000, 1000, 9999, &[], false),
            denied
        );
        assert_eq!(
            check_dir_write_dac(0o077, 1000, 2000, 1000, 2000, &[2000], false),
            denied
        );

        // Group class (0o030) matches egid or supplementary groups and beats other.
        assert_eq!(
            check_dir_write_dac(0o030, 0, 2000, 1000, 2000, &[], false),
            Ok(())
        );
        assert_eq!(
            check_dir_write_dac(0o030, 0, 2000, 1000, 9999, &[42, 2000], false),
            Ok(())
        );
        assert_eq!(
            check_dir_write_dac(0o020, 0, 2000, 1000, 2000, &[], false),
            denied
        );
        assert_eq!(
            check_dir_write_dac(0o010, 0, 2000, 1000, 9999, &[2000], false),
            denied
        );
        assert_eq!(
            check_dir_write_dac(0o007, 0, 2000, 1000, 2000, &[], false),
            denied
        );
        assert_eq!(
            check_dir_write_dac(0o007, 0, 2000, 1000, 9999, &[2000], false),
            denied
        );

        // Other class (0o003) applies when neither owner nor group matches.
        assert_eq!(
            check_dir_write_dac(0o003, 0, 2000, 1000, 9999, &[42], false),
            Ok(())
        );
        assert_eq!(
            check_dir_write_dac(0o002, 0, 2000, 1000, 9999, &[42], false),
            denied
        );
        assert_eq!(
            check_dir_write_dac(0o001, 0, 2000, 1000, 9999, &[42], false),
            denied
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_classify_mount_flags_prefers_bind() {
        let raw: u64 = kani::any();
        let flags = MountFlags::from_bits_truncate(raw);
        let action = classify_mount_flags(flags);
        if flags.contains(MountFlags::MS_BIND) {
            assert_eq!(action, MountAction::Bind);
        }
    }

    #[kani::proof]
    fn kani_validate_remount_flags_locked_monotonic() {
        let locked: u64 = kani::any();
        let cur = MountFlags::from_bits_truncate(kani::any::<u64>());
        let req = MountFlags::from_bits_truncate(kani::any::<u64>());
        if validate_remount_flags(locked, cur, req).is_ok() {
            if (locked & MNT_LOCK_READONLY) != 0 && cur.contains(MountFlags::MS_RDONLY) {
                assert!(req.contains(MountFlags::MS_RDONLY));
            }
            if (locked & MNT_LOCK_NOSUID) != 0 && cur.contains(MountFlags::MS_NOSUID) {
                assert!(req.contains(MountFlags::MS_NOSUID));
            }
            if (locked & MNT_LOCK_NODEV) != 0 && cur.contains(MountFlags::MS_NODEV) {
                assert!(req.contains(MountFlags::MS_NODEV));
            }
            if (locked & MNT_LOCK_NOEXEC) != 0 && cur.contains(MountFlags::MS_NOEXEC) {
                assert!(req.contains(MountFlags::MS_NOEXEC));
            }
            if (locked & MNT_LOCK_ATIME) != 0 && cur.contains(MountFlags::MS_NOATIME) {
                assert!(req.contains(MountFlags::MS_NOATIME));
            }
        }
    }

    #[kani::proof]
    fn kani_validate_mount_table_insert_bounded() {
        let count: usize = kani::any();
        match validate_mount_table_insert(count) {
            Ok(()) => assert!(count < MAX_MOUNTS),
            Err(MountError::MountLimitExceeded) => assert!(count >= MAX_MOUNTS),
            Err(_) => panic!("unexpected error"),
        }
    }

    #[kani::proof]
    fn kani_apply_mount_setattr_preserves_locked_bits() {
        let locked: u64 = kani::any();
        let cur: u64 = kani::any();
        let attr_set: u64 = kani::any();
        let attr_clr: u64 = kani::any();
        if let Ok(next) = apply_mount_setattr(locked, cur, attr_set, attr_clr) {
            if (locked & MNT_LOCK_READONLY) != 0 && (cur & MOUNT_ATTR_RDONLY) != 0 {
                assert!((next & MOUNT_ATTR_RDONLY) != 0);
            }
            if (locked & MNT_LOCK_NOSUID) != 0 && (cur & MOUNT_ATTR_NOSUID) != 0 {
                assert!((next & MOUNT_ATTR_NOSUID) != 0);
            }
            if (locked & MNT_LOCK_NODEV) != 0 && (cur & MOUNT_ATTR_NODEV) != 0 {
                assert!((next & MOUNT_ATTR_NODEV) != 0);
            }
            if (locked & MNT_LOCK_NOEXEC) != 0 && (cur & MOUNT_ATTR_NOEXEC) != 0 {
                assert!((next & MOUNT_ATTR_NOEXEC) != 0);
            }
        }
    }

    #[kani::proof]
    fn kani_allows_suid_mount_requires_init_cap() {
        let flags = MountFlags::from_bits_truncate(kani::any::<u64>());
        let has_cap: bool = kani::any();
        let in_user_ns: bool = kani::any();
        let ok = allows_suid_mount(flags, has_cap, in_user_ns);
        if !flags.contains(MountFlags::MS_NOSUID) && (!has_cap || in_user_ns) {
            assert!(!ok);
        }
    }

    #[kani::proof]
    fn kani_validate_suid_remount_rejects_unprivileged_clear() {
        let locked: u64 = kani::any();
        let cur = MountFlags::from_bits_truncate(kani::any::<u64>());
        let req = MountFlags::from_bits_truncate(kani::any::<u64>());
        let has_cap: bool = kani::any();
        let in_user_ns: bool = kani::any();
        if validate_suid_remount(locked, cur, req, has_cap, in_user_ns).is_ok()
            && cur.contains(MountFlags::MS_NOSUID)
            && !req.contains(MountFlags::MS_NOSUID)
        {
            assert!(has_cap && !in_user_ns);
            assert!((locked & MNT_LOCK_NOSUID) == 0);
        }
    }

    #[kani::proof]
    fn kani_ramfs_quota_never_overflows_or_exceeds_cap() {
        let max_b: u64 = kani::any();
        let a: u64 = kani::any();
        let b: u64 = kani::any();
        let mut q = RamfsQuota::new(max_b, 4);
        if q.try_alloc_bytes(a).is_ok() {
            assert!(q.used_bytes() <= max_b);
            if q.try_alloc_bytes(b).is_ok() {
                assert!(q.used_bytes() <= max_b);
                assert!(q.used_bytes() >= a);
            } else {
                assert_eq!(q.used_bytes(), a);
            }
        } else {
            assert_eq!(q.used_bytes(), 0);
        }
    }

    #[kani::proof]
    fn kani_lock_mask_for_user_ns_locks_nosuid() {
        let flags = MountFlags::from_bits_truncate(kani::any::<u64>());
        let in_user_ns: bool = kani::any();
        let locked = lock_mask_for_user_ns(flags, in_user_ns);
        if in_user_ns && flags.contains(MountFlags::MS_NOSUID) {
            assert!((locked & MNT_LOCK_NOSUID) != 0);
            let req = MountFlags::from_bits_truncate(kani::any::<u64>());
            if !req.contains(MountFlags::MS_NOSUID) {
                assert_eq!(
                    validate_suid_remount(locked, flags, req, true, false),
                    Err(MountError::LockedFlagViolation)
                );
            }
        }
        if !in_user_ns {
            assert_eq!(locked, 0);
        }
    }

    #[kani::proof]
    fn kani_decode_umount_flags_fail_closed() {
        let raw: i32 = kani::any();
        let bits = raw as u32;
        match decode_umount_flags(raw) {
            Ok(plan) => {
                assert_eq!(bits & !UMOUNT_VALID_FLAGS, 0);
                assert!(!(plan.expire && (plan.force || plan.detach)));
                assert_eq!(plan.skip_sync, plan.detach || plan.force);
                assert_eq!(plan.nofollow, (bits & UMOUNT_NOFOLLOW) != 0);
            }
            Err(MountError::InvalidValue) => {
                let bad_bits = (bits & !UMOUNT_VALID_FLAGS) != 0;
                let bad_expire = (bits & MNT_EXPIRE) != 0 && (bits & (MNT_FORCE | MNT_DETACH)) != 0;
                assert!(bad_bits || bad_expire);
            }
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_check_mount_writable_and_dir_dac_sound() {
        let read_only: bool = kani::any();
        match check_mount_writable(read_only) {
            Ok(()) => assert!(!read_only),
            Err(VfsAccessError::ReadOnlyFilesystem) => assert!(read_only),
            Err(VfsAccessError::PermissionDenied) => unreachable!(),
        }

        let dir_mode: u32 = kani::any();
        let dir_uid: u32 = kani::any();
        let dir_gid: u32 = kani::any();
        let euid: u32 = kani::any();
        let egid: u32 = kani::any();
        let groups: [u32; 2] = [kani::any(), kani::any()];
        let has_dac_override: bool = kani::any();

        let res = check_dir_write_dac(
            dir_mode,
            dir_uid,
            dir_gid,
            euid,
            egid,
            &groups,
            has_dac_override,
        );
        let in_group = egid == dir_gid || groups[0] == dir_gid || groups[1] == dir_gid;
        let required = if euid == dir_uid {
            0o300
        } else if in_group {
            0o030
        } else {
            0o003
        };
        let expected_ok = euid == 0 || has_dac_override || (dir_mode & required) == required;
        assert_eq!(res.is_ok(), expected_ok);
        if let Err(err) = res {
            assert_eq!(err, VfsAccessError::PermissionDenied);
        }
        if !has_dac_override
            && euid != 0
            && dir_uid == 0
            && dir_gid == 0
            && dir_mode == 0o755
            && egid != 0
            && groups[0] != 0
            && groups[1] != 0
        {
            assert_eq!(res, Err(VfsAccessError::PermissionDenied));
        }
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_ramfs_quota_bytes_never_oversubscribes() {
        loom::model(|| {
            let q = Arc::new(AtomicRamfsQuota::new(100, 4));
            let q1 = Arc::clone(&q);
            let q2 = Arc::clone(&q);
            let t1 = thread::spawn(move || q1.try_alloc_bytes(60).is_ok());
            let t2 = thread::spawn(move || q2.try_alloc_bytes(60).is_ok());
            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert!(r1 ^ r2);
            assert_eq!(q.used_bytes(), 60);
            q.free_bytes(60);
            assert_eq!(q.used_bytes(), 0);
        });
    }

    #[test]
    fn loom_ramfs_quota_inode_cas_exact() {
        loom::model(|| {
            let q = Arc::new(AtomicRamfsQuota::new(1024, 1));
            let q1 = Arc::clone(&q);
            let q2 = Arc::clone(&q);
            let t1 = thread::spawn(move || {
                if q1.try_alloc_inode().is_ok() {
                    q1.free_inode();
                    true
                } else {
                    false
                }
            });
            let t2 = thread::spawn(move || {
                if q2.try_alloc_inode().is_ok() {
                    q2.free_inode();
                    true
                } else {
                    false
                }
            });
            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert!(r1 || r2);
            assert_eq!(q.used_inodes(), 0);
        });
    }
}
