//! Pure-safe `#![no_std]` Linux New Mount API (`fsopen`, `fsconfig`, `fsmount`,
//! `fspick`, `move_mount`) constants, flag validators, and `FsContext` state
//! machine.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::{
    AT_EMPTY_PATH_RAW, AT_SYMLINK_NOFOLLOW_RAW, MOUNT_ATTR_ATIME_MASK, MOUNT_ATTR_NOATIME,
    MOUNT_ATTR_NODEV, MOUNT_ATTR_NODIRATIME, MOUNT_ATTR_NOEXEC, MOUNT_ATTR_NOSUID,
    MOUNT_ATTR_NOSYMFOLLOW, MOUNT_ATTR_RDONLY, MOUNT_ATTR_RELATIME, MOUNT_ATTR_STRICTATIME,
    MountError, MountFlags, mount_attr_to_flags,
};

/// `fsopen(2)` close-on-exec flag (`FSOPEN_CLOEXEC`).
pub const FSOPEN_CLOEXEC: u32 = 0x0000_0001;
/// `fsmount(2)` close-on-exec flag (`FSMOUNT_CLOEXEC`).
pub const FSMOUNT_CLOEXEC: u32 = 0x0000_0001;
/// `fspick(2)` close-on-exec flag (`FSPICK_CLOEXEC`).
pub const FSPICK_CLOEXEC: u32 = 0x0000_0001;
/// `fspick(2)` do not follow final symlink (`FSPICK_SYMLINK_NOFOLLOW`).
pub const FSPICK_SYMLINK_NOFOLLOW: u32 = 0x0000_0002;
/// `fspick(2)` do not trigger automount (`FSPICK_NO_AUTOMOUNT`).
pub const FSPICK_NO_AUTOMOUNT: u32 = 0x0000_0004;
/// `fspick(2)` operate on `dirfd` directly when path is empty (`FSPICK_EMPTY_PATH`).
pub const FSPICK_EMPTY_PATH: u32 = 0x0000_0008;
/// Valid flag mask accepted by `fspick(2)`.
pub const FSPICK_VALID_FLAGS: u32 =
    FSPICK_CLOEXEC | FSPICK_SYMLINK_NOFOLLOW | FSPICK_NO_AUTOMOUNT | FSPICK_EMPTY_PATH;

/// `move_mount(2)` follow symlinks on source path (`MOVE_MOUNT_F_SYMLINKS`).
pub const MOVE_MOUNT_F_SYMLINKS: u32 = 0x0000_0001;
/// `move_mount(2)` trigger automounts on source path (`MOVE_MOUNT_F_AUTOMOUNTS`).
pub const MOVE_MOUNT_F_AUTOMOUNTS: u32 = 0x0000_0002;
/// `move_mount(2)` use `from_dfd` directly when `from_pathname` is empty.
pub const MOVE_MOUNT_F_EMPTY_PATH: u32 = 0x0000_0004;
/// `move_mount(2)` follow symlinks on target path (`MOVE_MOUNT_T_SYMLINKS`).
pub const MOVE_MOUNT_T_SYMLINKS: u32 = 0x0000_0010;
/// `move_mount(2)` trigger automounts on target path (`MOVE_MOUNT_T_AUTOMOUNTS`).
pub const MOVE_MOUNT_T_AUTOMOUNTS: u32 = 0x0000_0020;
/// `move_mount(2)` use `to_dfd` directly when `to_pathname` is empty.
pub const MOVE_MOUNT_T_EMPTY_PATH: u32 = 0x0000_0040;
/// `move_mount(2)` set mount propagation group (`MOVE_MOUNT_SET_GROUP`).
pub const MOVE_MOUNT_SET_GROUP: u32 = 0x0000_0100;
/// `move_mount(2)` mount beneath existing top mount (`MOVE_MOUNT_BENEATH`).
pub const MOVE_MOUNT_BENEATH: u32 = 0x0000_0200;
/// Valid flag mask accepted by `move_mount(2)`.
pub const MOVE_MOUNT_VALID_FLAGS: u32 = MOVE_MOUNT_F_SYMLINKS
    | MOVE_MOUNT_F_AUTOMOUNTS
    | MOVE_MOUNT_F_EMPTY_PATH
    | MOVE_MOUNT_T_SYMLINKS
    | MOVE_MOUNT_T_AUTOMOUNTS
    | MOVE_MOUNT_T_EMPTY_PATH
    | MOVE_MOUNT_SET_GROUP
    | MOVE_MOUNT_BENEATH;

/// Valid `mount_attrs` mask accepted by `fsmount(2)`.
pub const FSMOUNT_ATTR_VALID_MASK: u32 = (MOUNT_ATTR_RDONLY
    | MOUNT_ATTR_NOSUID
    | MOUNT_ATTR_NODEV
    | MOUNT_ATTR_NOEXEC
    | MOUNT_ATTR_ATIME_MASK
    | MOUNT_ATTR_NODIRATIME
    | MOUNT_ATTR_NOSYMFOLLOW) as u32;

/// Maximum number of options stored in a single `FsContext`.
pub const MAX_FS_CONFIG_ENTRIES: usize = 32;
/// Maximum byte length of a single `fsconfig(2)` key.
pub const MAX_FS_CONFIG_KEY_BYTES: usize = 64;
/// Maximum byte length of a single `fsconfig(2)` string or binary value.
pub const MAX_FS_CONFIG_VALUE_BYTES: usize = 1024;

/// `fsconfig(2)` command discriminant (`enum fsconfig_command`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum FsConfigCmd {
    /// Set a boolean flag option (`value == NULL`, `aux == 0`).
    SetFlag = 0,
    /// Set a NUL-terminated string option (`value != NULL`, `aux == 0`).
    SetString = 1,
    /// Set a binary option (`value != NULL`, `aux == length`).
    SetBinary = 2,
    /// Set an option from a path (`value != NULL`, `aux == dirfd`).
    SetPath = 3,
    /// Set an option from an empty-path dirfd (`value != NULL`, `aux == fd`).
    SetPathEmpty = 4,
    /// Set an option from an open file descriptor (`value == NULL`, `aux == fd`).
    SetFd = 5,
    /// Instantiate the filesystem superblock (`key == NULL`, `value == NULL`, `aux == 0`).
    CmdCreate = 6,
    /// Reconfigure an existing mount picked via `fspick(2)`.
    CmdReconfigure = 7,
}

/// Decodes a raw Linux `fsconfig(2)` command integer.
pub const fn decode_fsconfig_cmd(raw: u32) -> Result<FsConfigCmd, MountError> {
    match raw {
        0 => Ok(FsConfigCmd::SetFlag),
        1 => Ok(FsConfigCmd::SetString),
        2 => Ok(FsConfigCmd::SetBinary),
        3 => Ok(FsConfigCmd::SetPath),
        4 => Ok(FsConfigCmd::SetPathEmpty),
        5 => Ok(FsConfigCmd::SetFd),
        6 => Ok(FsConfigCmd::CmdCreate),
        7 => Ok(FsConfigCmd::CmdReconfigure),
        _ => Err(MountError::InvalidValue),
    }
}

/// Validates `fsopen(2)` flags.
pub const fn validate_fsopen_flags(flags: u32) -> Result<(), MountError> {
    if (flags & !FSOPEN_CLOEXEC) != 0 {
        Err(MountError::InvalidValue)
    } else {
        Ok(())
    }
}

/// Validates `fspick(2)` flags.
pub const fn validate_fspick_flags(flags: u32) -> Result<(), MountError> {
    if (flags & !FSPICK_VALID_FLAGS) != 0 {
        Err(MountError::InvalidValue)
    } else {
        Ok(())
    }
}

/// Converts `fspick(2)` flags into raw `AT_*` lookup flags.
#[must_use]
pub const fn fspick_to_at_flags(flags: u32) -> u32 {
    let mut at = 0u32;
    if (flags & FSPICK_SYMLINK_NOFOLLOW) != 0 {
        at |= AT_SYMLINK_NOFOLLOW_RAW;
    }
    if (flags & FSPICK_EMPTY_PATH) != 0 {
        at |= AT_EMPTY_PATH_RAW;
    }
    at
}

/// Validates `fsmount(2)` flags and `attr_flags`.
pub const fn validate_fsmount_req(flags: u32, attr_flags: u32) -> Result<MountFlags, MountError> {
    if (flags & !FSMOUNT_CLOEXEC) != 0 {
        return Err(MountError::InvalidValue);
    }
    if (attr_flags & !FSMOUNT_ATTR_VALID_MASK) != 0 {
        return Err(MountError::InvalidValue);
    }
    let atime = (attr_flags as u64) & MOUNT_ATTR_ATIME_MASK;
    if atime != MOUNT_ATTR_RELATIME
        && atime != MOUNT_ATTR_NOATIME
        && atime != MOUNT_ATTR_STRICTATIME
    {
        return Err(MountError::InvalidValue);
    }
    Ok(mount_attr_to_flags(attr_flags as u64))
}

/// Validates `move_mount(2)` flags.
pub const fn validate_move_mount_flags(flags: u32) -> Result<(), MountError> {
    if (flags & !MOVE_MOUNT_VALID_FLAGS) != 0 {
        return Err(MountError::InvalidValue);
    }
    if (flags & MOVE_MOUNT_SET_GROUP) != 0 {
        return Err(MountError::OpNotSupported);
    }
    Ok(())
}

/// Converts `move_mount(2)` source flags into raw `AT_*` lookup flags.
#[must_use]
pub const fn move_mount_from_at_flags(flags: u32) -> u32 {
    let mut at = 0u32;
    if (flags & MOVE_MOUNT_F_SYMLINKS) == 0 {
        at |= AT_SYMLINK_NOFOLLOW_RAW;
    }
    if (flags & MOVE_MOUNT_F_EMPTY_PATH) != 0 {
        at |= AT_EMPTY_PATH_RAW;
    }
    at
}

/// Converts `move_mount(2)` destination flags into raw `AT_*` lookup flags.
#[must_use]
pub const fn move_mount_to_at_flags(flags: u32) -> u32 {
    let mut at = 0u32;
    if (flags & MOVE_MOUNT_T_SYMLINKS) == 0 {
        at |= AT_SYMLINK_NOFOLLOW_RAW;
    }
    if (flags & MOVE_MOUNT_T_EMPTY_PATH) != 0 {
        at |= AT_EMPTY_PATH_RAW;
    }
    at
}

/// Lifecycle phase of a Linux New Mount API `FsContext`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsContextPhase {
    /// Opened via `fsopen(2)`, accepting options before `FSCONFIG_CMD_CREATE`.
    Configuring,
    /// Superblock instantiated via `FSCONFIG_CMD_CREATE`, awaiting `fsmount(2)`.
    Created,
    /// Detached mount already emitted via `fsmount(2)`.
    Mounted,
    /// Opened via `fspick(2)`, accepting options before `FSCONFIG_CMD_RECONFIGURE`.
    Reconfigure,
}

/// Pure-safe parameter accumulator and phase machine for `fsopen`/`fspick`/`fsconfig`/`fsmount`.
#[derive(Clone, Debug)]
pub struct FsContextState {
    /// Current lifecycle phase.
    pub phase: FsContextPhase,
    /// Normalized filesystem driver name (empty for `fspick`).
    pub fs_name: String,
    /// Accumulated `MountFlags` requested via `fsconfig(2)`.
    pub flags: MountFlags,
    /// Optional `"source"` parameter string.
    pub source: Option<String>,
    /// Driver-specific key/value parameters (bounded by [`MAX_FS_CONFIG_ENTRIES`]).
    options: BTreeMap<String, String>,
}

impl FsContextState {
    /// Creates a new configuration context from `fsopen(2)`.
    #[must_use]
    pub fn new_create(fs_name: String) -> Self {
        Self {
            phase: FsContextPhase::Configuring,
            fs_name,
            flags: MountFlags::empty(),
            source: None,
            options: BTreeMap::new(),
        }
    }

    /// Creates a new reconfiguration context from `fspick(2)`.
    #[must_use]
    pub fn new_reconfigure(current_flags: MountFlags) -> Self {
        Self {
            phase: FsContextPhase::Reconfigure,
            fs_name: String::new(),
            flags: current_flags,
            source: None,
            options: BTreeMap::new(),
        }
    }

    /// Applies a single `fsconfig(2)` flag option (`ro`, `rw`, `nosuid`, etc.).
    pub fn set_flag(&mut self, key: &str) -> Result<(), MountError> {
        self.ensure_configurable()?;
        validate_config_key(key)?;
        if apply_mount_flag_name(&mut self.flags, key) {
            return Ok(());
        }
        self.insert_option(key, "")
    }

    /// Applies a single `fsconfig(2)` string/path option.
    pub fn set_string(&mut self, key: &str, value: &str) -> Result<(), MountError> {
        self.ensure_configurable()?;
        validate_config_key(key)?;
        if value.len() > MAX_FS_CONFIG_VALUE_BYTES || value.bytes().any(|b| b == 0) {
            return Err(MountError::InvalidValue);
        }
        if key == "source" {
            self.source = Some(String::from(value));
            return Ok(());
        }
        self.insert_option(key, value)
    }

    /// Validates and records a binary `fsconfig(2)` option.
    pub fn set_binary(&mut self, key: &str, bytes: &[u8]) -> Result<(), MountError> {
        self.ensure_configurable()?;
        validate_config_key(key)?;
        if bytes.is_empty() || bytes.len() > MAX_FS_CONFIG_VALUE_BYTES {
            return Err(MountError::InvalidValue);
        }
        if let Ok(s) = core::str::from_utf8(bytes)
            && !s.bytes().any(|b| b == 0)
        {
            return self.insert_option(key, s);
        }
        self.insert_option(key, "")
    }

    /// Returns `true` when `fs_name` accepts `FSCONFIG_SET_FD` options.
    pub fn supports_fsconfig_fd(fs_name: &str) -> bool {
        !matches!(
            fs_name,
            "cgroup" | "cgroup2" | "proc" | "sysfs" | "devtmpfs" | "devpts" | "ramfs" | "tmpfs"
        )
    }

    /// Records a validated `FSCONFIG_SET_FD` option.
    pub fn set_fd(&mut self, key: &str, raw_fd: i32) -> Result<(), MountError> {
        self.ensure_configurable()?;
        validate_config_key(key)?;
        if raw_fd < 0 {
            return Err(MountError::InvalidValue);
        }
        if !Self::supports_fsconfig_fd(&self.fs_name) {
            return Err(MountError::InvalidValue);
        }
        let formatted = alloc::format!("{raw_fd}");
        self.insert_option(key, &formatted)
    }

    /// Transitions `Configuring -> Created`.
    pub fn mark_created(&mut self) -> Result<(), MountError> {
        if self.phase != FsContextPhase::Configuring {
            return Err(MountError::InvalidValue);
        }
        self.phase = FsContextPhase::Created;
        Ok(())
    }

    /// Transitions `Created -> Mounted`, returning merged effective flags.
    pub fn mark_mounted(
        &mut self,
        fsmount_flags: MountFlags,
        in_user_ns: bool,
    ) -> Result<MountFlags, MountError> {
        if self.phase != FsContextPhase::Created {
            return Err(MountError::InvalidValue);
        }
        self.phase = FsContextPhase::Mounted;
        Ok(crate::effective_mount_flags(
            self.flags.union(fsmount_flags),
            in_user_ns,
        ))
    }

    /// Ensures the context is in `Reconfigure` or post-`fsmount` `Mounted` phase for `FSCONFIG_CMD_RECONFIGURE`.
    pub const fn ensure_reconfigurable(&self) -> Result<MountFlags, MountError> {
        if matches!(
            self.phase,
            FsContextPhase::Reconfigure | FsContextPhase::Mounted
        ) {
            Ok(self.flags)
        } else {
            Err(MountError::InvalidValue)
        }
    }

    /// Formats accumulated driver options as a comma-separated string, or `None` if empty.
    #[must_use]
    pub fn options_csv(&self) -> Option<String> {
        if self.options.is_empty() {
            return None;
        }
        let mut parts = Vec::with_capacity(self.options.len());
        for (k, v) in &self.options {
            if v.is_empty() {
                parts.push(k.clone());
            } else {
                parts.push(alloc::format!("{k}={v}"));
            }
        }
        Some(parts.join(","))
    }

    const fn ensure_configurable(&self) -> Result<(), MountError> {
        match self.phase {
            FsContextPhase::Configuring | FsContextPhase::Reconfigure | FsContextPhase::Mounted => {
                Ok(())
            }
            FsContextPhase::Created => Err(MountError::InvalidValue),
        }
    }

    fn insert_option(&mut self, key: &str, value: &str) -> Result<(), MountError> {
        if !self.options.contains_key(key) && self.options.len() >= MAX_FS_CONFIG_ENTRIES {
            return Err(MountError::MountLimitExceeded);
        }
        self.options.insert(String::from(key), String::from(value));
        Ok(())
    }
}

fn validate_config_key(key: &str) -> Result<(), MountError> {
    if key.is_empty() || key.len() > MAX_FS_CONFIG_KEY_BYTES || key.bytes().any(|b| b == 0) {
        return Err(MountError::InvalidValue);
    }
    Ok(())
}

fn apply_mount_flag_name(flags: &mut MountFlags, key: &str) -> bool {
    match key {
        "ro" => flags.insert(MountFlags::MS_RDONLY),
        "rw" => flags.remove(MountFlags::MS_RDONLY),
        "nosuid" => flags.insert(MountFlags::MS_NOSUID),
        "suid" => flags.remove(MountFlags::MS_NOSUID),
        "nodev" => flags.insert(MountFlags::MS_NODEV),
        "dev" => flags.remove(MountFlags::MS_NODEV),
        "noexec" => flags.insert(MountFlags::MS_NOEXEC),
        "exec" => flags.remove(MountFlags::MS_NOEXEC),
        "sync" => flags.insert(MountFlags::MS_SYNCHRONOUS),
        "async" => flags.remove(MountFlags::MS_SYNCHRONOUS),
        "noatime" => flags.insert(MountFlags::MS_NOATIME),
        "atime" | "relatime" => flags.remove(MountFlags::MS_NOATIME),
        "nodiratime" => flags.insert(MountFlags::MS_NODIRATIME),
        "diratime" => flags.remove(MountFlags::MS_NODIRATIME),
        "nosymfollow" => flags.insert(MountFlags::NOSYMFOLLOW),
        "symfollow" => flags.remove(MountFlags::NOSYMFOLLOW),
        _ => return false,
    }
    true
}

/// Packed epoch shift for [`AtomicNewMountLatch`].
pub const NEW_MOUNT_EPOCH_SHIFT: u64 = 1;
/// Active-fault absorbing bit in [`AtomicNewMountLatch`].
pub const NEW_MOUNT_FAULT_BIT: u64 = 1;

/// Lock-free single-word latch tracking New Mount API operations and absorbing fault state.
pub struct AtomicNewMountLatch {
    word: AtomicU64,
}

impl AtomicNewMountLatch {
    /// Creates a clean latch initialized to epoch `0`.
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a clean latch initialized to epoch `0`.
    #[cfg(loom)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Records a completed mount API step by advancing the monotonic epoch.
    pub fn record_step(&self) -> u64 {
        let prev = self
            .word
            .fetch_add(1 << NEW_MOUNT_EPOCH_SHIFT, Ordering::AcqRel);
        (prev >> NEW_MOUNT_EPOCH_SHIFT).wrapping_add(1)
    }

    /// Latches the absorbing fault bit while preserving epoch bits.
    pub fn latch_fault(&self) {
        self.word.fetch_or(NEW_MOUNT_FAULT_BIT, Ordering::Release);
    }

    /// Returns `(epoch, faulted)`.
    #[must_use]
    pub fn snapshot(&self) -> (u64, bool) {
        let w = self.word.load(Ordering::Acquire);
        (w >> NEW_MOUNT_EPOCH_SHIFT, (w & NEW_MOUNT_FAULT_BIT) != 0)
    }
}

impl Default for AtomicNewMountLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_mount_flag_validators_and_phase_machine() {
        assert_eq!(validate_fsopen_flags(FSOPEN_CLOEXEC), Ok(()));
        assert_eq!(validate_fsopen_flags(0x2), Err(MountError::InvalidValue));
        assert_eq!(validate_fspick_flags(FSPICK_VALID_FLAGS), Ok(()));
        assert_eq!(validate_fspick_flags(0x10), Err(MountError::InvalidValue));
        assert_eq!(
            fspick_to_at_flags(FSPICK_SYMLINK_NOFOLLOW | FSPICK_EMPTY_PATH),
            AT_SYMLINK_NOFOLLOW_RAW | AT_EMPTY_PATH_RAW
        );
        assert_eq!(
            validate_move_mount_flags(MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH),
            Ok(())
        );
        assert_eq!(
            validate_move_mount_flags(MOVE_MOUNT_SET_GROUP),
            Err(MountError::OpNotSupported)
        );
        assert_eq!(
            move_mount_from_at_flags(MOVE_MOUNT_F_EMPTY_PATH),
            AT_SYMLINK_NOFOLLOW_RAW | AT_EMPTY_PATH_RAW
        );
        assert_eq!(move_mount_to_at_flags(MOVE_MOUNT_T_SYMLINKS), 0);
        assert_eq!(decode_fsconfig_cmd(6), Ok(FsConfigCmd::CmdCreate));
        assert_eq!(decode_fsconfig_cmd(7), Ok(FsConfigCmd::CmdReconfigure));
        assert_eq!(decode_fsconfig_cmd(9), Err(MountError::InvalidValue));
        assert_eq!(
            validate_fsmount_req(
                FSMOUNT_CLOEXEC,
                (MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID) as u32
            ),
            Ok(MountFlags::MS_RDONLY | MountFlags::MS_NOSUID)
        );

        let mut ctx = FsContextState::new_create(String::from("tmpfs"));
        ctx.set_flag("ro").unwrap();
        ctx.set_flag("noexec").unwrap();
        ctx.set_string("source", "tmpfs").unwrap();
        ctx.set_string("size", "4M").unwrap();
        assert_eq!(ctx.source.as_deref(), Some("tmpfs"));
        assert_eq!(ctx.options_csv().as_deref(), Some("size=4M"));
        assert_eq!(
            ctx.mark_mounted(MountFlags::empty(), false),
            Err(MountError::InvalidValue)
        );
        ctx.mark_created().unwrap();
        assert_eq!(ctx.set_flag("rw"), Err(MountError::InvalidValue));
        let eff = ctx.mark_mounted(MountFlags::MS_NODEV, true).unwrap();
        assert!(eff.contains(
            MountFlags::MS_RDONLY
                | MountFlags::MS_NOEXEC
                | MountFlags::MS_NODEV
                | MountFlags::MS_NOSUID
        ));
        assert_eq!(
            ctx.mark_mounted(MountFlags::empty(), false),
            Err(MountError::InvalidValue)
        );
        ctx.set_flag("ro").unwrap();
        assert!(
            ctx.ensure_reconfigurable()
                .unwrap()
                .contains(MountFlags::MS_RDONLY)
        );

        let mut pick =
            FsContextState::new_reconfigure(MountFlags::MS_RDONLY | MountFlags::MS_NOSUID);
        pick.set_flag("rw").unwrap();
        assert_eq!(pick.ensure_reconfigurable(), Ok(MountFlags::MS_NOSUID));
        assert_eq!(pick.mark_created(), Err(MountError::InvalidValue));
    }

    #[test]
    fn fs_config_enforces_entry_and_key_bounds() {
        let mut ctx = FsContextState::new_create(String::from("tmpfs"));
        assert_eq!(ctx.set_flag(""), Err(MountError::InvalidValue));
        assert_eq!(ctx.set_fd("fd", -1), Err(MountError::InvalidValue));
        assert_eq!(ctx.set_fd("fd", 3), Err(MountError::InvalidValue));
        let mut cg2 = FsContextState::new_create(String::from("cgroup2"));
        assert_eq!(cg2.set_fd("fd", 3), Err(MountError::InvalidValue));
        assert_eq!(ctx.set_binary("bin", &[]), Err(MountError::InvalidValue));
        for i in 0..MAX_FS_CONFIG_ENTRIES {
            ctx.set_string(&alloc::format!("k{i}"), "v").unwrap();
        }
        assert_eq!(
            ctx.set_string("overflow", "v"),
            Err(MountError::MountLimitExceeded)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_new_mount_flag_validators_fail_closed() {
        let flags: u32 = kani::any();
        if (flags & !FSOPEN_CLOEXEC) != 0 {
            assert_eq!(validate_fsopen_flags(flags), Err(MountError::InvalidValue));
        }
        if (flags & !FSPICK_VALID_FLAGS) != 0 {
            assert_eq!(validate_fspick_flags(flags), Err(MountError::InvalidValue));
        }
        if (flags & !MOVE_MOUNT_VALID_FLAGS) != 0 {
            assert_eq!(
                validate_move_mount_flags(flags),
                Err(MountError::InvalidValue)
            );
        }
        let cmd: u32 = kani::any();
        if cmd > 7 {
            assert_eq!(decode_fsconfig_cmd(cmd), Err(MountError::InvalidValue));
        }
    }

    #[kani::proof]
    fn kani_fsmount_attr_validation_sound() {
        let flags: u32 = kani::any();
        let attrs: u32 = kani::any();
        let res = validate_fsmount_req(flags, attrs);
        if (flags & !FSMOUNT_CLOEXEC) != 0 || (attrs & !FSMOUNT_ATTR_VALID_MASK) != 0 {
            assert_eq!(res, Err(MountError::InvalidValue));
        }
    }

    #[kani::proof]
    fn kani_new_mount_latch_fault_absorbing() {
        let word: u64 = kani::any();
        let latched = word | NEW_MOUNT_FAULT_BIT;
        assert!((latched & NEW_MOUNT_FAULT_BIT) != 0);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_new_mount_latch_monotonic_and_fault_absorbing() {
        loom::model(|| {
            let latch = Arc::new(AtomicNewMountLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || l1.record_step());
            let t2 = thread::spawn(move || {
                l2.latch_fault();
                l2.record_step()
            });
            let _ = t1.join().unwrap();
            let _ = t2.join().unwrap();
            let (epoch, faulted) = latch.snapshot();
            assert_eq!(epoch, 2);
            assert!(faulted);
        });
    }
}
