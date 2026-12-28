//! Pure-safe Linux extended attribute (`setxattr` / `getxattr` / `listxattr` /
//! `removexattr`) flags, limits, and argument validation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{borrow::ToOwned, collections::BTreeMap, string::String, vec::Vec};
use bitflags::bitflags;

/// POSIX `ENODATA` (`No data available`, `-61` on Linux x86_64/arm64).
pub const ENODATA_RET: usize = (-61isize) as usize;

/// Error returned by [`FallbackXattrStore`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XattrStoreError {
    /// Attribute already exists and `XATTR_CREATE` was set.
    AlreadyExists,
    /// Attribute or inode entry does not exist.
    NotFound,
}

/// Pure-safe in-memory fallback xattr store keyed by `(fs_id, inode_id)`.
#[derive(Debug, Default)]
pub struct FallbackXattrStore {
    entries: BTreeMap<(u64, u64), BTreeMap<String, Vec<u8>>>,
}

impl FallbackXattrStore {
    /// Creates an empty fallback xattr store.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Sets `name` to `value` on `key`, respecting `create` and `replace`.
    pub fn set(
        &mut self,
        key: (u64, u64),
        name: &str,
        value: &[u8],
        create: bool,
        replace: bool,
    ) -> Result<(), XattrStoreError> {
        let map = self.entries.entry(key).or_default();
        if let Some(slot) = map.get_mut(name) {
            if create {
                return Err(XattrStoreError::AlreadyExists);
            }
            *slot = value.to_vec();
            Ok(())
        } else {
            if replace {
                return Err(XattrStoreError::NotFound);
            }
            map.insert(name.to_owned(), value.to_vec());
            Ok(())
        }
    }

    /// Fetches the value of `name` on `key`.
    pub fn get(&self, key: (u64, u64), name: &str) -> Result<Vec<u8>, XattrStoreError> {
        self.entries
            .get(&key)
            .and_then(|map| map.get(name))
            .cloned()
            .ok_or(XattrStoreError::NotFound)
    }

    /// Lists attribute names stored on `key`.
    #[must_use]
    pub fn list(&self, key: (u64, u64)) -> Vec<String> {
        self.entries
            .get(&key)
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Removes `name` from `key`, pruning empty inode maps.
    pub fn remove(&mut self, key: (u64, u64), name: &str) -> Result<(), XattrStoreError> {
        let map = self
            .entries
            .get_mut(&key)
            .ok_or(XattrStoreError::NotFound)?;
        if map.remove(name).is_none() {
            return Err(XattrStoreError::NotFound);
        }
        if map.is_empty() {
            self.entries.remove(&key);
        }
        Ok(())
    }

    /// Clears all fallback attributes recorded for `key`.
    pub fn clear_inode(&mut self, key: (u64, u64)) {
        self.entries.remove(&key);
    }
}

/// Maximum Linux xattr attribute name length in bytes (excluding NUL).
pub const MAX_XATTR_NAME_LEN: usize = 255;

/// Maximum accepted xattr value payload size (2 MiB).
pub const MAX_XATTR_VALUE_SIZE: usize = 2 * 1024 * 1024;

/// Maximum Linux `listxattr(2)` buffer size (`XATTR_LIST_MAX`, 64 KiB).
pub const MAX_XATTR_LIST_SIZE: usize = 64 * 1024;

/// Minimum `struct xattr_args` size (`XATTR_ARGS_SIZE_VER0`).
pub const XATTR_ARGS_SIZE_VER0: usize = 16;

/// Maximum accepted extensible `struct xattr_args` size.
pub const XATTR_ARGS_MAX_SIZE: usize = 256;

/// `AT_SYMLINK_NOFOLLOW` bit accepted by `setxattrat(2)` / `getxattrat(2)`.
pub const AT_SYMLINK_NOFOLLOW_XATTR: u32 = 0x100;

/// `AT_EMPTY_PATH` bit accepted by `setxattrat(2)` / `getxattrat(2)`.
pub const AT_EMPTY_PATH_XATTR: u32 = 0x1000;

/// Valid `at_flags` mask accepted by `setxattrat(2)` / `getxattrat(2)`.
pub const XATTRAT_VALID_AT_FLAGS: u32 = AT_SYMLINK_NOFOLLOW_XATTR | AT_EMPTY_PATH_XATTR;

bitflags! {
    /// Flags accepted by `setxattr(2)`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SetXattrFlags: i32 {
        /// Create attribute only; fail if it already exists (`XATTR_CREATE`).
        const CREATE = 0x1;
        /// Replace attribute only; fail if it does not exist (`XATTR_REPLACE`).
        const REPLACE = 0x2;
    }
}

/// Error classification matching Linux xattr errno semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XattrError {
    /// Unknown or mutually exclusive `setxattr` flags (`EINVAL`).
    InvalidValue,
    /// Empty/overlong attribute name or oversized value/list payload (`ERANGE`).
    RangeError,
    /// Unprivileged access to a restricted xattr namespace (`EPERM`).
    PermissionDenied,
    /// Missing, unknown, or malformed xattr namespace prefix (`EOPNOTSUPP`).
    InvalidNamespace,
}

/// Recognized Linux extended-attribute namespace prefixes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XattrNamespace {
    /// `user.*` attributes.
    User,
    /// `trusted.*` attributes (requires `CAP_SYS_ADMIN` for read and write).
    Trusted,
    /// `security.*` attributes (requires `CAP_SYS_ADMIN` for write).
    Security,
    /// `system.*` attributes (requires `CAP_SYS_ADMIN` for write).
    System,
    /// Unknown or malformed namespace prefix.
    Unknown,
}

/// Splits `user.*` / `trusted.*` / `security.*` into ext/f2fs/bcachefs `(name_index, suffix)`.
#[must_use]
pub fn split_fs_xattr_name(name: &str) -> Option<(u8, &[u8])> {
    let (idx, rest) = if let Some(rest) = name.strip_prefix("user.") {
        (1, rest)
    } else if let Some(rest) = name.strip_prefix("trusted.") {
        (4, rest)
    } else {
        let rest = name.strip_prefix("security.")?;
        (6, rest)
    };
    (!rest.is_empty()).then_some((idx, rest.as_bytes()))
}

/// Returns the namespace prefix for an ext/f2fs/bcachefs `name_index`.
#[must_use]
pub const fn fs_xattr_prefix(name_index: u8) -> Option<&'static str> {
    match name_index {
        1 => Some("user."),
        4 => Some("trusted."),
        6 => Some("security."),
        _ => None,
    }
}

/// Validates a `listxattr(2)` output size against [`MAX_XATTR_LIST_SIZE`].
pub const fn validate_xattr_list_size(size: usize) -> Result<(), XattrError> {
    if size > MAX_XATTR_LIST_SIZE {
        return Err(XattrError::RangeError);
    }
    Ok(())
}

/// Classifies an xattr name into its Linux namespace, rejecting empty suffixes,
/// NUL bytes, and ASCII control characters.
#[must_use]
pub fn classify_xattr_namespace(name: &str) -> XattrNamespace {
    if name.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return XattrNamespace::Unknown;
    }
    if let Some(rest) = name.strip_prefix("user.") {
        return if rest.is_empty() {
            XattrNamespace::Unknown
        } else {
            XattrNamespace::User
        };
    }
    if let Some(rest) = name.strip_prefix("trusted.") {
        return if rest.is_empty() {
            XattrNamespace::Unknown
        } else {
            XattrNamespace::Trusted
        };
    }
    if let Some(rest) = name.strip_prefix("security.") {
        return if rest.is_empty() {
            XattrNamespace::Unknown
        } else {
            XattrNamespace::Security
        };
    }
    if let Some(rest) = name.strip_prefix("system.") {
        return if rest.is_empty() {
            XattrNamespace::Unknown
        } else {
            XattrNamespace::System
        };
    }
    XattrNamespace::Unknown
}

/// Validates namespace syntax, name length bounds, and privilege checks for
/// `trusted.*`, `security.*`, and `system.*` attributes.
pub fn validate_xattr_access(
    name: &str,
    has_cap_sys_admin: bool,
    is_write: bool,
) -> Result<XattrNamespace, XattrError> {
    validate_xattr_name_len(name.len())?;
    let ns = classify_xattr_namespace(name);
    match ns {
        XattrNamespace::Unknown => Err(XattrError::InvalidNamespace),
        XattrNamespace::User => Ok(ns),
        XattrNamespace::Trusted => {
            if has_cap_sys_admin {
                Ok(ns)
            } else {
                Err(XattrError::PermissionDenied)
            }
        }
        XattrNamespace::Security | XattrNamespace::System => {
            if !is_write || has_cap_sys_admin {
                Ok(ns)
            } else {
                Err(XattrError::PermissionDenied)
            }
        }
    }
}

/// Decodes raw `setxattr(2)` flags, rejecting unknown bits and `CREATE | REPLACE`.
pub const fn decode_setxattr_flags(raw: i32) -> Result<SetXattrFlags, XattrError> {
    match raw {
        0 => Ok(SetXattrFlags::empty()),
        1 => Ok(SetXattrFlags::CREATE),
        2 => Ok(SetXattrFlags::REPLACE),
        _ => Err(XattrError::InvalidValue),
    }
}

/// Validates an xattr attribute name (`1..=255` bytes).
pub const fn validate_xattr_name_len(len: usize) -> Result<(), XattrError> {
    if len == 0 || len > MAX_XATTR_NAME_LEN {
        return Err(XattrError::RangeError);
    }
    Ok(())
}

/// Validates an xattr value payload size (`<= 2 MiB`).
pub const fn validate_xattr_value_size(size: usize) -> Result<(), XattrError> {
    if size > MAX_XATTR_VALUE_SIZE {
        return Err(XattrError::RangeError);
    }
    Ok(())
}

/// Decodes and validates a raw little-endian `struct xattr_args` buffer.
pub fn decode_xattr_args(
    raw: &[u8],
    at_flags: u32,
    is_set: bool,
) -> Result<(u64, u32, u32), XattrError> {
    let size = raw.len();
    if size < XATTR_ARGS_SIZE_VER0 {
        return Err(XattrError::InvalidValue);
    }
    if size > XATTR_ARGS_MAX_SIZE {
        return Err(XattrError::RangeError);
    }
    if raw[XATTR_ARGS_SIZE_VER0..].iter().any(|&b| b != 0) {
        return Err(XattrError::RangeError);
    }
    let value_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let value_size = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    let xattr_flags = u32::from_le_bytes(raw[12..16].try_into().unwrap());
    validate_xattrat_args(size, at_flags, xattr_flags, value_size as u64, is_set)?;
    Ok((value_ptr, value_size, xattr_flags))
}

/// Validates scalar arguments for `setxattrat(2)` and `getxattrat(2)`.
pub const fn validate_xattrat_args(
    args_size: usize,
    at_flags: u32,
    raw_xattr_flags: u32,
    value_size: u64,
    is_set: bool,
) -> Result<SetXattrFlags, XattrError> {
    if args_size < XATTR_ARGS_SIZE_VER0 || args_size > XATTR_ARGS_MAX_SIZE {
        return Err(XattrError::InvalidValue);
    }
    if (at_flags & !XATTRAT_VALID_AT_FLAGS) != 0 {
        return Err(XattrError::InvalidValue);
    }
    if value_size > MAX_XATTR_VALUE_SIZE as u64 {
        return Err(XattrError::RangeError);
    }
    if is_set {
        if raw_xattr_flags > 2 {
            return Err(XattrError::InvalidValue);
        }
        decode_setxattr_flags(raw_xattr_flags as i32)
    } else if raw_xattr_flags != 0 {
        Err(XattrError::InvalidValue)
    } else {
        Ok(SetXattrFlags::empty())
    }
}

/// Validates all scalar arguments of a `setxattr(2)` call.
pub const fn validate_setxattr_request(
    name_len: usize,
    value_size: usize,
    flags: i32,
) -> Result<SetXattrFlags, XattrError> {
    let decoded = match decode_setxattr_flags(flags) {
        Ok(f) => f,
        Err(e) => return Err(e),
    };
    if let Err(e) = validate_xattr_name_len(name_len) {
        return Err(e);
    }
    if let Err(e) = validate_xattr_value_size(value_size) {
        return Err(e);
    }
    Ok(decoded)
}

/// Base directory inode selected when resolving an xattr path syscall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XattrResolveBase {
    /// Absolute path: resolve from the task's root inode (`task.root`).
    Root,
    /// Relative path: resolve from the task's current working directory (`task.cwd`).
    Cwd,
}

/// Selects the lookup starting inode for `getxattr`/`setxattr`/`listxattr`/`removexattr`
/// and their `l*` variants.
#[must_use]
pub const fn resolve_base_for_path(is_absolute: bool) -> XattrResolveBase {
    if is_absolute {
        XattrResolveBase::Root
    } else {
        XattrResolveBase::Cwd
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_valid_and_rejects_invalid_flags() {
        assert_eq!(decode_setxattr_flags(0), Ok(SetXattrFlags::empty()));
        assert_eq!(decode_setxattr_flags(1), Ok(SetXattrFlags::CREATE));
        assert_eq!(decode_setxattr_flags(2), Ok(SetXattrFlags::REPLACE));
        assert_eq!(decode_setxattr_flags(3), Err(XattrError::InvalidValue));
        assert_eq!(decode_setxattr_flags(-1), Err(XattrError::InvalidValue));
    }

    #[test]
    fn validates_name_length_bounds() {
        assert_eq!(validate_xattr_name_len(0), Err(XattrError::RangeError));
        assert_eq!(validate_xattr_name_len(1), Ok(()));
        assert_eq!(validate_xattr_name_len(MAX_XATTR_NAME_LEN), Ok(()));
        assert_eq!(
            validate_xattr_name_len(MAX_XATTR_NAME_LEN + 1),
            Err(XattrError::RangeError)
        );
    }

    #[test]
    fn validates_value_size_bounds() {
        assert_eq!(validate_xattr_value_size(0), Ok(()));
        assert_eq!(validate_xattr_value_size(MAX_XATTR_VALUE_SIZE), Ok(()));
        assert_eq!(
            validate_xattr_value_size(MAX_XATTR_VALUE_SIZE + 1),
            Err(XattrError::RangeError)
        );
    }

    #[test]
    fn combined_request_validation_order() {
        assert_eq!(
            validate_setxattr_request(0, MAX_XATTR_VALUE_SIZE + 1, 3),
            Err(XattrError::InvalidValue)
        );
        assert_eq!(
            validate_setxattr_request(0, 10, 1),
            Err(XattrError::RangeError)
        );
        assert_eq!(
            validate_setxattr_request(12, MAX_XATTR_VALUE_SIZE, 2),
            Ok(SetXattrFlags::REPLACE)
        );
    }

    #[test]
    fn resolves_path_base_from_absoluteness() {
        assert_eq!(resolve_base_for_path(true), XattrResolveBase::Root);
        assert_eq!(resolve_base_for_path(false), XattrResolveBase::Cwd);
    }

    #[test]
    fn validates_list_size_and_namespace_privileges() {
        assert_eq!(validate_xattr_list_size(0), Ok(()));
        assert_eq!(validate_xattr_list_size(MAX_XATTR_LIST_SIZE), Ok(()));
        assert_eq!(
            validate_xattr_list_size(MAX_XATTR_LIST_SIZE + 1),
            Err(XattrError::RangeError)
        );
        assert_eq!(
            validate_xattr_access("user.comment", false, true),
            Ok(XattrNamespace::User)
        );
        assert_eq!(
            validate_xattr_access("trusted.overlay.opaque", false, false),
            Err(XattrError::PermissionDenied)
        );
        assert_eq!(
            validate_xattr_access("trusted.overlay.opaque", true, true),
            Ok(XattrNamespace::Trusted)
        );
        assert_eq!(
            validate_xattr_access("security.capability", false, false),
            Ok(XattrNamespace::Security)
        );
        assert_eq!(
            validate_xattr_access("security.capability", false, true),
            Err(XattrError::PermissionDenied)
        );
        assert_eq!(
            validate_xattr_access("user.", true, true),
            Err(XattrError::InvalidNamespace)
        );
        assert_eq!(
            validate_xattr_access("user.a\0b", true, true),
            Err(XattrError::InvalidNamespace)
        );
        assert_eq!(
            validate_xattr_access("unknown.foo", true, true),
            Err(XattrError::InvalidNamespace)
        );
        assert_eq!(
            validate_xattrat_args(XATTR_ARGS_SIZE_VER0, AT_EMPTY_PATH_XATTR, 1, 64, true),
            Ok(SetXattrFlags::CREATE)
        );
        assert_eq!(
            validate_xattrat_args(
                XATTR_ARGS_SIZE_VER0,
                AT_SYMLINK_NOFOLLOW_XATTR,
                0,
                64,
                false
            ),
            Ok(SetXattrFlags::empty())
        );
        assert_eq!(
            validate_xattrat_args(XATTR_ARGS_SIZE_VER0, 0, 1, 64, false),
            Err(XattrError::InvalidValue)
        );
        assert_eq!(
            validate_xattrat_args(8, 0, 0, 64, true),
            Err(XattrError::InvalidValue)
        );
        assert_eq!(
            validate_xattrat_args(XATTR_ARGS_SIZE_VER0, 0x4000, 0, 64, true),
            Err(XattrError::InvalidValue)
        );
        assert_eq!(
            validate_xattrat_args(
                XATTR_ARGS_SIZE_VER0,
                0,
                0,
                MAX_XATTR_VALUE_SIZE as u64 + 1,
                true,
            ),
            Err(XattrError::RangeError)
        );
    }
    #[test]
    fn fallback_xattr_store_lifecycle() {
        let mut s = FallbackXattrStore::new();
        let k = (1, 42);
        assert_eq!(s.get(k, "user.a"), Err(XattrStoreError::NotFound));
        assert_eq!(
            s.set(k, "user.a", b"v1", false, true),
            Err(XattrStoreError::NotFound)
        );
        s.set(k, "user.a", b"v1", true, false).unwrap();
        assert_eq!(
            s.set(k, "user.a", b"v2", true, false),
            Err(XattrStoreError::AlreadyExists)
        );
        s.set(k, "user.a", b"v2", false, true).unwrap();
        assert_eq!(s.get(k, "user.a"), Ok(b"v2".to_vec()));
        assert_eq!(s.list(k), alloc::vec![String::from("user.a")]);
        s.remove(k, "user.a").unwrap();
        assert!(s.list(k).is_empty());
        assert_eq!(s.remove(k, "user.a"), Err(XattrStoreError::NotFound));
        s.set(k, "user.b", b"x", false, false).unwrap();
        s.clear_inode(k);
        assert!(s.list(k).is_empty());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_decode_setxattr_flags_exclusive() {
        let raw: i32 = kani::any();
        match decode_setxattr_flags(raw) {
            Ok(f) => {
                assert!(!(f.contains(SetXattrFlags::CREATE) && f.contains(SetXattrFlags::REPLACE)))
            }
            Err(XattrError::InvalidValue) => assert!(raw < 0 || raw > 2),
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_validate_xattr_list_size_exact() {
        let size: usize = kani::any();
        match validate_xattr_list_size(size) {
            Ok(()) => assert!(size <= MAX_XATTR_LIST_SIZE),
            Err(XattrError::RangeError) => assert!(size > MAX_XATTR_LIST_SIZE),
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_validate_setxattr_request_bounds() {
        let name_len: usize = kani::any();
        let val_size: usize = kani::any();
        let flags: i32 = kani::any();
        if validate_setxattr_request(name_len, val_size, flags).is_ok() {
            assert!(name_len >= 1 && name_len <= MAX_XATTR_NAME_LEN);
            assert!(val_size <= MAX_XATTR_VALUE_SIZE);
            assert!((0..=2).contains(&flags));
        }
    }

    #[kani::proof]
    fn kani_resolve_base_for_path_exact() {
        let is_abs: bool = kani::any();
        match resolve_base_for_path(is_abs) {
            XattrResolveBase::Root => assert!(is_abs),
            XattrResolveBase::Cwd => assert!(!is_abs),
        }
    }

    #[kani::proof]
    fn kani_validate_xattrat_args_sound() {
        let size: usize = kani::any();
        let at_flags: u32 = kani::any();
        let raw_flags: u32 = kani::any();
        let val_size: u64 = kani::any();
        let is_set: bool = kani::any();
        if let Ok(decoded) = validate_xattrat_args(size, at_flags, raw_flags, val_size, is_set) {
            assert!(size >= XATTR_ARGS_SIZE_VER0 && size <= XATTR_ARGS_MAX_SIZE);
            assert_eq!(at_flags & !XATTRAT_VALID_AT_FLAGS, 0);
            assert!(val_size <= MAX_XATTR_VALUE_SIZE as u64);
            if !is_set {
                assert_eq!(raw_flags, 0);
                assert_eq!(decoded, SetXattrFlags::empty());
            } else {
                assert!(raw_flags <= 2);
            }
        }
    }
}
