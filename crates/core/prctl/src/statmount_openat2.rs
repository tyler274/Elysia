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
    /// Path escapes the resolution anchor directory (`EXDEV`).
    EscapesRoot,
    /// Path traversal crosses a mount boundary (`EXDEV`).
    CrossDevice,
    /// Path traversal encountered a disallowed symlink or magic link (`ELOOP`).
    SymlinkDenied,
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

/// Decodes and validates a raw little-endian `struct open_how` buffer.
///
/// Rejects trailing non-zero extension bytes beyond [`OPEN_HOW_SIZE_VER0`] with
/// [`MountOpenError::InvalidBounds`].
pub fn decode_open_how(raw: &[u8]) -> Result<(u64, u64, u64), MountOpenError> {
    let size = raw.len();
    if size < OPEN_HOW_SIZE_VER0 {
        return Err(MountOpenError::InvalidSize);
    }
    if size > OPEN_HOW_MAX_SIZE {
        return Err(MountOpenError::InvalidBounds);
    }
    if raw[OPEN_HOW_SIZE_VER0..].iter().any(|&b| b != 0) {
        return Err(MountOpenError::InvalidBounds);
    }
    let flags = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let mode = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let resolve = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    validate_open_how(size, flags, mode, resolve)?;
    Ok((flags, mode, resolve))
}

/// Normalizes a relative or absolute path against an optional absolute `base`.
pub fn normalize_abs_path(base: Option<&str>, raw: &str) -> alloc::string::String {
    let mut parts: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
    let seed = if raw.starts_with('/') { None } else { base };
    for src in seed.into_iter().chain(core::iter::once(raw)) {
        for comp in src.split('/') {
            match comp {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                seg => parts.push(seg),
            }
        }
    }
    let mut out = alloc::string::String::with_capacity(raw.len() + 16);
    if parts.is_empty() {
        out.push('/');
    } else {
        for seg in parts {
            out.push('/');
            out.push_str(seg);
        }
    }
    out
}

/// Outcome of validating final target file type against `openat2(2)` open flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenFinalCheck {
    /// `O_DIRECTORY` set on non-directory (`ENOTDIR`).
    NotADirectory,
    /// `O_WRONLY`/`O_RDWR` set on directory (`EISDIR`).
    IsADirectory,
}

/// Validates `O_DIRECTORY` / directory write flags and reports whether `O_TRUNC`
/// should truncate the target regular file.
pub const fn openat2_check_final(
    is_dir: bool,
    is_reg: bool,
    o_directory: bool,
    o_wronly_or_rdwr: bool,
    o_trunc: bool,
) -> Result<bool, OpenFinalCheck> {
    if o_directory && !is_dir {
        return Err(OpenFinalCheck::NotADirectory);
    }
    if is_dir && o_wronly_or_rdwr {
        return Err(OpenFinalCheck::IsADirectory);
    }
    Ok(o_trunc && is_reg && o_wronly_or_rdwr)
}

/// Maximum symlink expansions allowed during one `openat2(2)` walk (`MAXSYMLINKS`).
pub const OPENAT2_MAX_SYMLINKS: usize = 40;

/// Action returned by [`openat2_classify_symlink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymlinkAction {
    /// Follow a regular symlink target.
    Follow,
    /// Follow a magic link target.
    FollowMagic,
}

/// Validates symlink/magic-link traversal rules for `openat2(2)` including
/// `O_NOFOLLOW`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS`, and
/// `RESOLVE_BENEATH`/`RESOLVE_IN_ROOT` magic-link rejection.
pub const fn openat2_classify_symlink(
    resolve: u64,
    is_last: bool,
    o_nofollow_set: bool,
    is_magic: bool,
    symlinks_followed: usize,
) -> Result<SymlinkAction, MountOpenError> {
    if is_last && o_nofollow_set {
        return Err(MountOpenError::SymlinkDenied);
    }
    if (resolve & RESOLVE_NO_SYMLINKS) != 0 {
        return Err(MountOpenError::SymlinkDenied);
    }
    if is_magic {
        if (resolve & (RESOLVE_BENEATH | RESOLVE_IN_ROOT)) != 0 {
            return Err(MountOpenError::CrossDevice);
        }
        if (resolve & RESOLVE_NO_MAGICLINKS) != 0 {
            return Err(MountOpenError::SymlinkDenied);
        }
    }
    if symlinks_followed >= OPENAT2_MAX_SYMLINKS {
        return Err(MountOpenError::SymlinkDenied);
    }
    if is_magic {
        Ok(SymlinkAction::FollowMagic)
    } else {
        Ok(SymlinkAction::Follow)
    }
}

/// Pure-safe path-component state machine for restricted `openat2(2)` walks.
pub struct Openat2Walk {
    resolve: u64,
    depth: usize,
    symlinks: usize,
    comps: alloc::vec::Vec<alloc::string::String>,
}

/// Next step emitted by [`Openat2Walk::next_component`].
#[derive(Debug, PartialEq, Eq)]
pub enum WalkStep {
    /// Lookup `name` (`is_last` indicates the final path component).
    Lookup {
        /// Component name.
        name: alloc::string::String,
        /// Whether this component is the final segment.
        is_last: bool,
    },
    /// Clamp traversal back to the `RESOLVE_IN_ROOT` anchor directory.
    ResetToAnchor,
    /// Traversal finished at the current inode.
    Done,
}

impl Openat2Walk {
    /// Starts a restricted walk for `path` under `resolve`.
    pub fn new(path: &str, resolve: u64) -> Self {
        Self {
            resolve,
            depth: 0,
            symlinks: 0,
            comps: openat2_split_reversed(path),
        }
    }

    /// Advances to the next component requiring VFS lookup.
    pub fn next_step(&mut self) -> Result<WalkStep, MountOpenError> {
        while let Some(comp) = self.comps.pop() {
            let is_last = self.comps.is_empty();
            if comp == "." {
                continue;
            }
            self.depth = openat2_step_depth(comp == "..", false, self.resolve, self.depth)?;
            if comp == ".." && (self.resolve & RESOLVE_IN_ROOT) != 0 && self.depth == 0 {
                return Ok(WalkStep::ResetToAnchor);
            }
            return Ok(WalkStep::Lookup {
                name: comp,
                is_last,
            });
        }
        Ok(WalkStep::Done)
    }

    /// Validates and records a symlink expansion, pushing relative/absolute
    /// components onto the walk stack and returning `true` when the walk must
    /// reset to its root/anchor.
    pub fn expand_symlink(
        &mut self,
        is_last: bool,
        o_nofollow: bool,
        is_magic: bool,
        link: &str,
    ) -> Result<bool, MountOpenError> {
        openat2_classify_symlink(self.resolve, is_last, o_nofollow, is_magic, self.symlinks)?;
        self.symlinks += 1;
        if is_magic {
            self.depth = 0;
            return Ok(true);
        }
        let is_abs = link.starts_with('/');
        if is_abs && (self.resolve & RESOLVE_BENEATH) != 0 {
            return Err(MountOpenError::CrossDevice);
        }
        self.comps.extend(openat2_split_reversed(link));
        if is_abs {
            self.depth = 0;
        }
        Ok(is_abs)
    }
}

/// Returns `true` when `resolve` requests restricted `openat2(2)` path walking.
pub const fn openat2_requires_restricted_walk(resolve: u64) -> bool {
    (resolve
        & (RESOLVE_BENEATH
            | RESOLVE_IN_ROOT
            | RESOLVE_NO_SYMLINKS
            | RESOLVE_NO_MAGICLINKS
            | RESOLVE_NO_XDEV))
        != 0
}

/// Splits a slash-delimited pathname into non-empty components in reverse order
/// (ready for stack-based `pop()` traversal).
pub fn openat2_split_reversed(path: &str) -> alloc::vec::Vec<alloc::string::String> {
    let mut parts: alloc::vec::Vec<alloc::string::String> = path
        .split('/')
        .filter(|c| !c.is_empty())
        .map(alloc::string::String::from)
        .collect();
    parts.reverse();
    parts
}

/// Checks a single path component under `openat2(2)` `RESOLVE_BENEATH` /
/// `RESOLVE_IN_ROOT` rules, returning the updated relative depth from `dirfd`.
pub const fn openat2_step_depth(
    is_dotdot: bool,
    is_dot: bool,
    resolve: u64,
    depth: usize,
) -> Result<usize, MountOpenError> {
    if is_dot {
        return Ok(depth);
    }
    if is_dotdot {
        if depth == 0 {
            if (resolve & RESOLVE_BENEATH) != 0 {
                return Err(MountOpenError::EscapesRoot);
            }
            if (resolve & RESOLVE_IN_ROOT) != 0 {
                return Ok(0);
            }
            return Ok(0);
        }
        return Ok(depth - 1);
    }
    match depth.checked_add(1) {
        Some(next) => Ok(next),
        None => Err(MountOpenError::InvalidBounds),
    }
}

/// Checks whether a symlink (or magic link) traversal is permitted under
/// `openat2(2)` `RESOLVE_NO_SYMLINKS` / `RESOLVE_NO_MAGICLINKS`.
pub const fn openat2_check_symlink(resolve: u64, is_magiclink: bool) -> Result<(), MountOpenError> {
    if (resolve & RESOLVE_NO_SYMLINKS) != 0 {
        return Err(MountOpenError::SymlinkDenied);
    }
    if is_magiclink && (resolve & RESOLVE_NO_MAGICLINKS) != 0 {
        return Err(MountOpenError::SymlinkDenied);
    }
    Ok(())
}

/// Checks whether crossing from filesystem `src_fs` to `dst_fs` is permitted
/// under `openat2(2)` `RESOLVE_NO_XDEV`.
pub const fn openat2_check_xdev(
    resolve: u64,
    src_fs: u64,
    dst_fs: u64,
) -> Result<(), MountOpenError> {
    if (resolve & RESOLVE_NO_XDEV) != 0 && src_fs != dst_fs {
        return Err(MountOpenError::CrossDevice);
    }
    Ok(())
}

/// Validates a full pathname against `RESOLVE_BENEATH` and `RESOLVE_IN_ROOT`
/// before lookup, returning `Ok(effective_depth)` on success.
pub fn openat2_validate_path(path: &str, resolve: u64) -> Result<usize, MountOpenError> {
    if path.starts_with('/') && (resolve & RESOLVE_BENEATH) != 0 {
        return Err(MountOpenError::EscapesRoot);
    }
    let mut depth = 0usize;
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        depth = openat2_step_depth(comp == "..", false, resolve, depth)?;
    }
    Ok(depth)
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
        assert_eq!(openat2_validate_path("a/b/../c", RESOLVE_BENEATH), Ok(2));
        assert_eq!(
            openat2_validate_path("a/../../etc/passwd", RESOLVE_BENEATH),
            Err(MountOpenError::EscapesRoot)
        );
        assert_eq!(
            openat2_validate_path("/etc/passwd", RESOLVE_BENEATH),
            Err(MountOpenError::EscapesRoot)
        );
        assert_eq!(openat2_validate_path("../../a", RESOLVE_IN_ROOT), Ok(1));
        assert_eq!(
            openat2_check_symlink(RESOLVE_NO_SYMLINKS, false),
            Err(MountOpenError::SymlinkDenied)
        );
        assert_eq!(
            openat2_check_symlink(RESOLVE_NO_MAGICLINKS, true),
            Err(MountOpenError::SymlinkDenied)
        );
        assert_eq!(openat2_check_symlink(RESOLVE_NO_MAGICLINKS, false), Ok(()));
        assert_eq!(
            openat2_check_xdev(RESOLVE_NO_XDEV, 1, 2),
            Err(MountOpenError::CrossDevice)
        );
        assert_eq!(openat2_check_xdev(RESOLVE_NO_XDEV, 7, 7), Ok(()));
        assert_eq!(
            openat2_check_final(false, true, true, false, false),
            Err(OpenFinalCheck::NotADirectory)
        );
        assert_eq!(
            openat2_check_final(true, false, false, true, false),
            Err(OpenFinalCheck::IsADirectory)
        );
        assert_eq!(
            openat2_check_final(false, true, false, true, true),
            Ok(true)
        );
        assert_eq!(
            openat2_check_final(false, true, false, false, true),
            Ok(false)
        );
        let mut w = Openat2Walk::new("/../../a", RESOLVE_IN_ROOT);
        assert_eq!(w.next_step(), Ok(WalkStep::ResetToAnchor));
        assert_eq!(w.next_step(), Ok(WalkStep::ResetToAnchor));
        assert_eq!(
            w.next_step(),
            Ok(WalkStep::Lookup {
                name: alloc::string::String::from("a"),
                is_last: true,
            })
        );
        assert_eq!(
            w.expand_symlink(true, true, false, "b"),
            Err(MountOpenError::SymlinkDenied)
        );
        assert_eq!(
            w.expand_symlink(false, false, true, ""),
            Err(MountOpenError::CrossDevice)
        );
        assert_eq!(
            w.expand_symlink(false, false, false, "/etc/passwd"),
            Ok(true)
        );
        let mut b = Openat2Walk::new("x", RESOLVE_BENEATH);
        assert_eq!(
            b.expand_symlink(false, false, true, ""),
            Err(MountOpenError::CrossDevice)
        );
        assert_eq!(
            b.expand_symlink(false, false, false, "/etc/passwd"),
            Err(MountOpenError::CrossDevice)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_openat2_step_depth_beneath_never_escapes() {
        let is_dotdot: bool = kani::any();
        let is_dot: bool = kani::any();
        let depth: usize = kani::any();
        let resolve = RESOLVE_BENEATH;
        match openat2_step_depth(is_dotdot, is_dot, resolve, depth) {
            Ok(next) => {
                if !is_dot && is_dotdot {
                    assert!(depth > 0 && next == depth - 1);
                } else if is_dot {
                    assert_eq!(next, depth);
                } else {
                    assert_eq!(next, depth + 1);
                }
            }
            Err(MountOpenError::EscapesRoot) => assert!(!is_dot && is_dotdot && depth == 0),
            Err(MountOpenError::InvalidBounds) => {
                assert!(!is_dot && !is_dotdot && depth == usize::MAX)
            }
            Err(_) => panic!("unexpected error"),
        }
    }

    #[kani::proof]
    fn kani_openat2_symlink_and_xdev_gates() {
        let resolve: u64 = kani::any();
        let is_magic: bool = kani::any();
        let src_fs: u64 = kani::any();
        let dst_fs: u64 = kani::any();
        if openat2_check_symlink(resolve, is_magic).is_ok() {
            assert_eq!(resolve & RESOLVE_NO_SYMLINKS, 0);
            if is_magic {
                assert_eq!(resolve & RESOLVE_NO_MAGICLINKS, 0);
            }
        }
        if openat2_check_xdev(resolve, src_fs, dst_fs).is_ok() && (resolve & RESOLVE_NO_XDEV) != 0 {
            assert_eq!(src_fs, dst_fs);
        }
    }
}
