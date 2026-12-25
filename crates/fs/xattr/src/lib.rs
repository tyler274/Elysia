//! Pure-safe Linux extended attribute (`setxattr` / `getxattr` / `listxattr` /
//! `removexattr`) flags, limits, and argument validation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use bitflags::bitflags;

/// Maximum Linux xattr attribute name length in bytes (excluding NUL).
pub const MAX_XATTR_NAME_LEN: usize = 255;

/// Maximum accepted xattr value payload size (2 MiB).
pub const MAX_XATTR_VALUE_SIZE: usize = 2 * 1024 * 1024;

/// Maximum Linux `listxattr(2)` buffer size (`XATTR_LIST_MAX`, 64 KiB).
pub const MAX_XATTR_LIST_SIZE: usize = 64 * 1024;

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
}
