//! Pure-safe Linux `openat2(2)`, `statmount(2)`, and `listmount(2)` ABI
//! validation contracts (Linux 7.4+ parity).

/// Minimum `struct open_how` size (`OPEN_HOW_SIZE_VER0`).
pub const OPEN_HOW_SIZE_VER0: usize = 24;
/// Maximum accepted extensible `struct open_how` size.
pub const OPEN_HOW_MAX_SIZE: usize = 256;

/// `RESOLVE_NO_XDEV`: forbid crossing mount boundaries.
pub const RESOLVE_NO_XDEV: u64 = 0x01;
/// `RESOLVE_NO_MAGICLINKS`: forbid magic link traversal.
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
/// `RESOLVE_NO_SYMLINKS`: forbid symlink traversal.
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
/// `RESOLVE_BENEATH`: forbid escaping beneath `dirfd`.
pub const RESOLVE_BENEATH: u64 = 0x08;
/// `RESOLVE_IN_ROOT`: treat `dirfd` as root during lookup.
pub const RESOLVE_IN_ROOT: u64 = 0x10;
/// `RESOLVE_CACHED`: fail with `EAGAIN` if lookup requires blocking I/O.
pub const RESOLVE_CACHED: u64 = 0x20;
/// Valid `openat2` `resolve` bitmask.
pub const RESOLVE_VALID_MASK: u64 = RESOLVE_NO_XDEV
    | RESOLVE_NO_MAGICLINKS
    | RESOLVE_NO_SYMLINKS
    | RESOLVE_BENEATH
    | RESOLVE_IN_ROOT
    | RESOLVE_CACHED;

/// Minimum `struct mnt_id_req` size (`MNT_ID_REQ_SIZE_VER0`).
pub const MNT_ID_REQ_SIZE_VER0: usize = 24;
/// Extended `struct mnt_id_req` size (`MNT_ID_REQ_SIZE_VER1`, includes `mnt_ns_fd`).
pub const MNT_ID_REQ_SIZE_VER1: usize = 32;
/// `LSMT_ROOT`: sentinel requesting listing from the caller's root mount.
pub const LSMT_ROOT: u64 = u64::MAX;
/// Maximum entries accepted in one `listmount(2)` call.
pub const MAX_LISTMOUNT_BATCH: usize = 4_096;
/// Maximum byte size accepted for a `statmount(2)` output buffer.
pub const MAX_STATMOUNT_BUF: usize = 65_536;
/// Valid `STATMOUNT_*` mask covering basic, fs-type, mnt-root, mnt-point, and opts.
pub const STATMOUNT_VALID_MASK: u64 = 0x0000_0000_0000_01FF;

/// Errors returned by `openat2`, `statmount`, and `listmount` validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountOpenError {
    /// Struct size outside supported ABI bounds (`EINVAL`/`E2BIG`).
    InvalidSize,
    /// Unknown or conflicting flags (`EINVAL`).
    InvalidFlags,
    /// Invalid file permission mode bits (`EINVAL`).
    InvalidMode,
    /// Output count or buffer exceeds safe bounds (`EINVAL`/`E2BIG`).
    InvalidBounds,
}

/// Validates `openat2(2)` `struct open_how` parameters.
pub const fn validate_open_how(
    size: usize,
    flags: u64,
    mode: u64,
    resolve: u64,
) -> Result<(), MountOpenError> {
    if size < OPEN_HOW_SIZE_VER0 || size > OPEN_HOW_MAX_SIZE {
        return Err(MountOpenError::InvalidSize);
    }
    if (resolve & !RESOLVE_VALID_MASK) != 0 {
        return Err(MountOpenError::InvalidFlags);
    }
    // RESOLVE_BENEATH and RESOLVE_IN_ROOT are mutually exclusive.
    if (resolve & RESOLVE_BENEATH) != 0 && (resolve & RESOLVE_IN_ROOT) != 0 {
        return Err(MountOpenError::InvalidFlags);
    }
    // O_CREAT (0o100) and O_TMPFILE (0o20200000) permit mode bits; otherwise mode must be 0.
    let creates = (flags & 0o100) != 0 || (flags & 0o20_200_000) == 0o20_200_000;
    if creates {
        if (mode & !0o7777) != 0 {
            return Err(MountOpenError::InvalidMode);
        }
    } else if mode != 0 {
        return Err(MountOpenError::InvalidMode);
    }
    Ok(())
}

/// Validates `statmount(2)` request size, mask, and output buffer size.
pub const fn validate_statmount_req(
    size: usize,
    spare: u32,
    param_mask: u64,
    bufsize: usize,
) -> Result<(), MountOpenError> {
    if size != MNT_ID_REQ_SIZE_VER0 && size != MNT_ID_REQ_SIZE_VER1 {
        return Err(MountOpenError::InvalidSize);
    }
    if spare != 0 || (param_mask & !STATMOUNT_VALID_MASK) != 0 {
        return Err(MountOpenError::InvalidFlags);
    }
    if bufsize == 0 || bufsize > MAX_STATMOUNT_BUF {
        return Err(MountOpenError::InvalidBounds);
    }
    Ok(())
}

/// Validates `listmount(2)` request size, reserved field, and output capacity.
pub const fn validate_listmount_req(
    size: usize,
    spare: u32,
    nr_mnt_ids: usize,
    flags: u64,
) -> Result<(), MountOpenError> {
    if size != MNT_ID_REQ_SIZE_VER0 && size != MNT_ID_REQ_SIZE_VER1 {
        return Err(MountOpenError::InvalidSize);
    }
    if spare != 0 || flags != 0 {
        return Err(MountOpenError::InvalidFlags);
    }
    if nr_mnt_ids == 0 || nr_mnt_ids > MAX_LISTMOUNT_BATCH {
        return Err(MountOpenError::InvalidBounds);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openat2_statmount_and_listmount_validation() {
        assert_eq!(
            validate_open_how(
                OPEN_HOW_SIZE_VER0,
                0o100,
                0o644,
                RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS
            ),
            Ok(())
        );
        assert_eq!(
            validate_open_how(OPEN_HOW_SIZE_VER0, 0, 0, RESOLVE_BENEATH | RESOLVE_IN_ROOT),
            Err(MountOpenError::InvalidFlags)
        );
        assert_eq!(
            validate_open_how(OPEN_HOW_SIZE_VER0, 0, 0o644, 0),
            Err(MountOpenError::InvalidMode)
        );
        assert_eq!(
            validate_statmount_req(MNT_ID_REQ_SIZE_VER1, 0, 0x1F, 4096),
            Ok(())
        );
        assert_eq!(
            validate_statmount_req(MNT_ID_REQ_SIZE_VER0, 1, 0x1F, 4096),
            Err(MountOpenError::InvalidFlags)
        );
        assert_eq!(
            validate_listmount_req(MNT_ID_REQ_SIZE_VER0, 0, 64, 0),
            Ok(())
        );
        assert_eq!(
            validate_listmount_req(MNT_ID_REQ_SIZE_VER0, 0, MAX_LISTMOUNT_BATCH + 1, 0),
            Err(MountOpenError::InvalidBounds)
        );
    }
}
