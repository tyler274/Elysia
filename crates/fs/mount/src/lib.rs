//! Pure-safe Linux `mount(2)` flags, filesystem alias normalization, and ZFS
//! mount option validation and formatting.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use bitflags::bitflags;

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
        "sysfs" => "sysfs",
        "cgroup2" => "cgroupfs",
        "ext4" => "ext4fs",
        "vfat" | "fat" | "fat32" | "fat16" | "msdos" => "fat32fs",
        "squashfs" => "squashfs",
        "overlayfs" => "overlay",
        s => s,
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

#[cfg(test)]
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
        assert_eq!(normalize_fs_name("zfs"), "zfs");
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
}
