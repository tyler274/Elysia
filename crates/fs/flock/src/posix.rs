//! Pure-safe POSIX (`F_GETLK`/`F_SETLK`/`F_SETLKW`) and Open File Description
//! (`F_OFD_GETLK`/`F_OFD_SETLK`/`F_OFD_SETLKW`) byte-range advisory lock table.
//!
//! All coordinates are inclusive byte ranges `[start, end]` where
//! `end == u64::MAX` represents "to EOF" (`l_len == 0`). No scheduler or
//! locking primitives live here; the kernel facade wraps [`PosixLockTable`] in
//! a `CondVar` and translates wakeup booleans directly into `WakeupType`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

/// `fcntl` command: query conflicting POSIX record lock.
pub const F_GETLK: u32 = 5;
/// `fcntl` command: non-blocking acquire/release POSIX record lock.
pub const F_SETLK: u32 = 6;
/// `fcntl` command: blocking acquire/release POSIX record lock.
pub const F_SETLKW: u32 = 7;
/// `fcntl` command: query conflicting Open File Description lock.
pub const F_OFD_GETLK: u32 = 36;
/// `fcntl` command: non-blocking acquire/release Open File Description lock.
pub const F_OFD_SETLK: u32 = 37;
/// `fcntl` command: blocking acquire/release Open File Description lock.
pub const F_OFD_SETLKW: u32 = 38;

/// Lock type: shared read lock (`F_RDLCK`).
pub const F_RDLCK: i16 = 0;
/// Lock type: exclusive write lock (`F_WRLCK`).
pub const F_WRLCK: i16 = 1;
/// Lock type: unlock (`F_UNLCK`).
pub const F_UNLCK: i16 = 2;

/// Whence: relative to byte 0 (`SEEK_SET`).
pub const SEEK_SET: i16 = 0;
/// Whence: relative to current file offset (`SEEK_CUR`).
pub const SEEK_CUR: i16 = 1;
/// Whence: relative to current file size (`SEEK_END`).
pub const SEEK_END: i16 = 2;

/// Size in bytes of Linux 64-bit `struct flock` on `x86_64` and `aarch64`.
pub const RAW_FLOCK_SIZE: usize = 32;

/// Byte-for-byte mirror of Linux 64-bit `struct flock` (`x86_64` / `aarch64`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawFlock {
    /// Lock type (`F_RDLCK`, `F_WRLCK`, or `F_UNLCK`).
    pub l_type: i16,
    /// Offset base (`SEEK_SET`, `SEEK_CUR`, or `SEEK_END`).
    pub l_whence: i16,
    /// Starting offset relative to `l_whence`.
    pub l_start: i64,
    /// Length in bytes (`0` means to EOF; negative extends backward).
    pub l_len: i64,
    /// Holder PID (must be `0` for `F_OFD_*` calls; `-1` when reporting OFD conflict).
    pub l_pid: i32,
}

const _: () = assert!(core::mem::size_of::<RawFlock>() == RAW_FLOCK_SIZE);
const _: () = assert!(core::mem::offset_of!(RawFlock, l_type) == 0);
const _: () = assert!(core::mem::offset_of!(RawFlock, l_whence) == 2);
const _: () = assert!(core::mem::offset_of!(RawFlock, l_start) == 8);
const _: () = assert!(core::mem::offset_of!(RawFlock, l_len) == 16);
const _: () = assert!(core::mem::offset_of!(RawFlock, l_pid) == 24);

impl RawFlock {
    /// Decodes a little-endian 32-byte buffer into [`RawFlock`].
    #[must_use]
    pub const fn from_le_bytes(buf: [u8; RAW_FLOCK_SIZE]) -> Self {
        Self {
            l_type: i16::from_le_bytes([buf[0], buf[1]]),
            l_whence: i16::from_le_bytes([buf[2], buf[3]]),
            l_start: i64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            l_len: i64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
            l_pid: i32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]),
        }
    }

    /// Encodes [`RawFlock`] into a little-endian 32-byte buffer with zeroed padding.
    #[must_use]
    pub fn to_le_bytes(self) -> [u8; RAW_FLOCK_SIZE] {
        let mut buf = [0u8; RAW_FLOCK_SIZE];
        buf[0..2].copy_from_slice(&self.l_type.to_le_bytes());
        buf[2..4].copy_from_slice(&self.l_whence.to_le_bytes());
        buf[8..16].copy_from_slice(&self.l_start.to_le_bytes());
        buf[16..24].copy_from_slice(&self.l_len.to_le_bytes());
        buf[24..28].copy_from_slice(&self.l_pid.to_le_bytes());
        buf
    }
}

/// Errors produced when decoding or resolving a POSIX/OFD lock request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PosixLockError {
    /// Invalid lock type, whence, range, or non-zero `l_pid` for OFD (`EINVAL`).
    InvalidValue,
    /// Computed byte range overflows `i64::MAX` (`EOVERFLOW`).
    Overflow,
}

/// Lock kind for an active byte-range lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockKind {
    /// Shared read lock (`F_RDLCK`).
    Read,
    /// Exclusive write lock (`F_WRLCK`).
    Write,
}

impl LockKind {
    /// Converts this lock kind back to Linux `l_type` constant.
    #[must_use]
    pub const fn to_raw(self) -> i16 {
        match self {
            Self::Read => F_RDLCK,
            Self::Write => F_WRLCK,
        }
    }
}

/// Decoded lock request type (`F_RDLCK`, `F_WRLCK`, or `F_UNLCK`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockRequestKind {
    /// Acquire a shared read lock.
    Read,
    /// Acquire an exclusive write lock.
    Write,
    /// Release locks overlapping the target range.
    Unlock,
}

/// Lock ownership domain: classic POSIX per-process vs OFD per-open-file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PosixLockOwner {
    /// Classic POSIX record lock (`F_GETLK`/`F_SETLK`/`F_SETLKW`), keyed by TGID.
    Process(u64),
    /// Open File Description lock (`F_OFD_*`), keyed by open-file ID.
    Ofd(u64),
}

/// Inclusive byte range `[start, end]`, with `end == u64::MAX` meaning to EOF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    /// Inclusive starting byte offset.
    pub start: u64,
    /// Inclusive ending byte offset (`u64::MAX` means infinity / EOF).
    pub end: u64,
}

impl ByteRange {
    /// Returns `true` if `self` and `other` share at least one byte.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start <= other.end && other.start <= self.end
    }

    /// Returns `true` if `other` starts immediately after `self` ends.
    #[must_use]
    pub const fn adjacent_before(self, other: Self) -> bool {
        self.end != u64::MAX && self.end + 1 == other.start
    }

    /// Converts this inclusive range to Linux `l_len` (`0` for to-EOF, or saturated).
    #[must_use]
    pub const fn to_raw_len(self) -> i64 {
        if self.end == u64::MAX {
            0
        } else {
            let span = self.end.saturating_sub(self.start);
            if span >= i64::MAX as u64 {
                i64::MAX
            } else {
                (span + 1) as i64
            }
        }
    }
}

/// Resolves `(l_whence, l_start, l_len)` relative to `file_pos` and `file_size`
/// into an inclusive [`ByteRange`].
pub const fn resolve_lock_range(
    whence: i16,
    l_start: i64,
    l_len: i64,
    file_pos: u64,
    file_size: u64,
) -> Result<ByteRange, PosixLockError> {
    let base: i128 = match whence {
        SEEK_SET => 0,
        SEEK_CUR => file_pos as i128,
        SEEK_END => file_size as i128,
        _ => return Err(PosixLockError::InvalidValue),
    };
    let origin = base + (l_start as i128);
    let max = i64::MAX as i128;

    if l_len == 0 {
        if origin < 0 {
            return Err(PosixLockError::InvalidValue);
        }
        if origin > max {
            return Err(PosixLockError::Overflow);
        }
        Ok(ByteRange {
            start: origin as u64,
            end: u64::MAX,
        })
    } else if l_len > 0 {
        if origin < 0 {
            return Err(PosixLockError::InvalidValue);
        }
        let end = origin + (l_len as i128) - 1;
        if end > max {
            return Err(PosixLockError::Overflow);
        }
        Ok(ByteRange {
            start: origin as u64,
            end: end as u64,
        })
    } else {
        let start = origin + (l_len as i128);
        let end = origin - 1;
        if start < 0 {
            return Err(PosixLockError::InvalidValue);
        }
        if end > max {
            return Err(PosixLockError::Overflow);
        }
        Ok(ByteRange {
            start: start as u64,
            end: end as u64,
        })
    }
}

/// Decoded `fcntl` lock command flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FcntlLockCmd {
    /// `true` for `F_OFD_*` commands; `false` for classic POSIX commands.
    pub is_ofd: bool,
    /// `true` for `F_*GETLK` queries.
    pub is_get: bool,
    /// `true` for blocking `F_*SETLKW` requests.
    pub is_wait: bool,
}

/// Decodes a raw `fcntl` command into [`FcntlLockCmd`], returning `None` for
/// non-lock commands.
#[must_use]
pub const fn decode_fcntl_lock_cmd(op: u32) -> Option<FcntlLockCmd> {
    let (is_ofd, is_get, is_wait) = match op {
        F_GETLK => (false, true, false),
        F_SETLK => (false, false, false),
        F_SETLKW => (false, false, true),
        F_OFD_GETLK => (true, true, false),
        F_OFD_SETLK => (true, false, false),
        F_OFD_SETLKW => (true, false, true),
        _ => return None,
    };
    Some(FcntlLockCmd {
        is_ofd,
        is_get,
        is_wait,
    })
}

/// Validates POSIX access-mode bits against a requested lock kind (`O_RDONLY=0`,
/// `O_WRONLY=1`, `O_RDWR=2`). Returns `true` if allowed.
#[must_use]
pub const fn lock_access_allowed(req: LockRequestKind, accmode: u32) -> bool {
    match req {
        LockRequestKind::Read => accmode != 1,
        LockRequestKind::Write => accmode != 0,
        LockRequestKind::Unlock => true,
    }
}

/// Prepared `fcntl` byte-range lock request decoded from userspace bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreparedLockReq {
    /// Decoded command flags (`is_ofd`, `is_get`, `is_wait`).
    pub cmd: FcntlLockCmd,
    /// Decoded request kind (`Read`, `Write`, or `Unlock`).
    pub req: LockRequestKind,
    /// Raw `struct flock` fields preserved for `F_GETLK` replies.
    pub raw: RawFlock,
    /// Resolved inclusive byte range.
    pub range: ByteRange,
}

/// Errors produced by [`prepare_fcntl_lock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrepareLockError {
    /// Invalid lock command, type, whence, `l_pid`, or negative range (`EINVAL`).
    InvalidValue,
    /// Computed byte range overflows `i64::MAX` (`EOVERFLOW`).
    Overflow,
    /// File descriptor access mode forbids the requested lock type (`EBADF`).
    BadAccessMode,
}

/// Validates and resolves a raw 32-byte `struct flock` payload for `fcntl`.
pub const fn prepare_fcntl_lock(
    op: u32,
    raw_bytes: [u8; RAW_FLOCK_SIZE],
    accmode: u32,
    file_pos: u64,
    file_size: u64,
) -> Result<PreparedLockReq, PrepareLockError> {
    let Some(cmd) = decode_fcntl_lock_cmd(op) else {
        return Err(PrepareLockError::InvalidValue);
    };
    let raw = RawFlock::from_le_bytes(raw_bytes);
    let req = match decode_lock_request(&raw, cmd.is_ofd) {
        Ok(r) => r,
        Err(PosixLockError::InvalidValue) => return Err(PrepareLockError::InvalidValue),
        Err(PosixLockError::Overflow) => return Err(PrepareLockError::Overflow),
    };
    if !cmd.is_get && !lock_access_allowed(req, accmode) {
        return Err(PrepareLockError::BadAccessMode);
    }
    let range = match resolve_lock_range(raw.l_whence, raw.l_start, raw.l_len, file_pos, file_size)
    {
        Ok(r) => r,
        Err(PosixLockError::InvalidValue) => return Err(PrepareLockError::InvalidValue),
        Err(PosixLockError::Overflow) => return Err(PrepareLockError::Overflow),
    };
    Ok(PreparedLockReq {
        cmd,
        req,
        raw,
        range,
    })
}

/// Decodes a [`RawFlock`] request kind and validates `l_pid == 0` when `is_ofd` is set.
pub const fn decode_lock_request(
    raw: &RawFlock,
    is_ofd: bool,
) -> Result<LockRequestKind, PosixLockError> {
    if is_ofd && raw.l_pid != 0 {
        return Err(PosixLockError::InvalidValue);
    }
    match raw.l_type {
        F_RDLCK => Ok(LockRequestKind::Read),
        F_WRLCK => Ok(LockRequestKind::Write),
        F_UNLCK => Ok(LockRequestKind::Unlock),
        _ => Err(PosixLockError::InvalidValue),
    }
}

/// A conflicting lock discovered by `F_GETLK`, `F_OFD_GETLK`, or `set_lock`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockConflict {
    /// Owner of the conflicting lock.
    pub owner: PosixLockOwner,
    /// Kind of the conflicting lock.
    pub kind: LockKind,
    /// Inclusive byte range of the conflicting lock.
    pub range: ByteRange,
}

impl LockConflict {
    /// Encodes this conflict into a Linux `struct flock` reply for `F_GETLK`.
    #[must_use]
    pub const fn to_raw_flock(self) -> RawFlock {
        RawFlock {
            l_type: self.kind.to_raw(),
            l_whence: SEEK_SET,
            l_start: self.range.start as i64,
            l_len: self.range.to_raw_len(),
            l_pid: match self.owner {
                PosixLockOwner::Process(tgid) => tgid as i32,
                PosixLockOwner::Ofd(_) => -1,
            },
        }
    }
}

/// Outcome of [`PosixLockTable::try_set_lock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PosixSetOutcome {
    /// `true` if the lock/unlock operation succeeded.
    pub applied: bool,
    /// `true` if waiting tasks should be woken (bytes unlocked or downgraded).
    pub wake_waiters: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OwnedRange {
    range: ByteRange,
    kind: LockKind,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct InodePosixLocks {
    by_owner: BTreeMap<PosixLockOwner, Vec<OwnedRange>>,
}

impl InodePosixLocks {
    fn is_empty(&self) -> bool {
        self.by_owner.is_empty()
    }

    fn find_conflict(
        &self,
        owner: PosixLockOwner,
        want: LockKind,
        target: ByteRange,
    ) -> Option<LockConflict> {
        for (&other_owner, ranges) in &self.by_owner {
            if other_owner == owner {
                continue;
            }
            for entry in ranges {
                if !entry.range.overlaps(target) {
                    continue;
                }
                if want == LockKind::Write || entry.kind == LockKind::Write {
                    return Some(LockConflict {
                        owner: other_owner,
                        kind: entry.kind,
                        range: entry.range,
                    });
                }
            }
        }
        None
    }

    fn apply_owner(
        &mut self,
        owner: PosixLockOwner,
        kind_opt: Option<LockKind>,
        target: ByteRange,
    ) -> bool {
        let mut wake_waiters = false;
        let existing = self.by_owner.remove(&owner).unwrap_or_default();
        let mut next = Vec::with_capacity(existing.len().saturating_add(2));

        for entry in existing {
            if !entry.range.overlaps(target) {
                next.push(entry);
                continue;
            }
            if kind_opt.is_none()
                || (entry.kind == LockKind::Write && kind_opt == Some(LockKind::Read))
            {
                wake_waiters = true;
            }
            if entry.range.start < target.start {
                next.push(OwnedRange {
                    range: ByteRange {
                        start: entry.range.start,
                        end: target.start - 1,
                    },
                    kind: entry.kind,
                });
            }
            if entry.range.end > target.end {
                next.push(OwnedRange {
                    range: ByteRange {
                        start: target.end + 1,
                        end: entry.range.end,
                    },
                    kind: entry.kind,
                });
            }
        }

        if let Some(kind) = kind_opt {
            next.push(OwnedRange {
                range: target,
                kind,
            });
        }

        next.sort_by_key(|entry| (entry.range.start, entry.range.end));
        let mut merged: Vec<OwnedRange> = Vec::with_capacity(next.len());
        for entry in next {
            if let Some(last) = merged.last_mut()
                && last.kind == entry.kind
                && (last.range.adjacent_before(entry.range) || last.range.overlaps(entry.range))
            {
                if entry.range.end > last.range.end {
                    last.range.end = entry.range.end;
                }
            } else {
                merged.push(entry);
            }
        }

        if !merged.is_empty() {
            self.by_owner.insert(owner, merged);
        }
        wake_waiters
    }

    fn release_owner(&mut self, owner: PosixLockOwner) -> bool {
        self.by_owner.remove(&owner).is_some()
    }
}

/// System-wide POSIX + OFD byte-range advisory lock table keyed by inode ID `K`.
#[derive(Clone, Debug)]
pub struct PosixLockTable<K: Ord + Copy> {
    by_inode: BTreeMap<K, InodePosixLocks>,
    by_owner: BTreeMap<PosixLockOwner, BTreeSet<K>>,
}

impl<K: Ord + Copy> Default for PosixLockTable<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Ord + Copy> PosixLockTable<K> {
    /// Creates an empty POSIX/OFD byte-range lock table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            by_inode: BTreeMap::new(),
            by_owner: BTreeMap::new(),
        }
    }

    /// Returns the number of inodes that currently hold at least one byte-range lock.
    #[must_use]
    pub fn active_inodes(&self) -> usize {
        self.by_inode.len()
    }

    /// Returns the number of distinct owners holding at least one byte-range lock.
    #[must_use]
    pub fn active_owners(&self) -> usize {
        self.by_owner.len()
    }

    /// Checks for a conflicting lock (`F_GETLK` / `F_OFD_GETLK`).
    ///
    /// Returns `None` when `request == Unlock` or no conflict exists.
    #[must_use]
    pub fn get_lock(
        &self,
        inode_id: K,
        owner: PosixLockOwner,
        request: LockRequestKind,
        range: ByteRange,
    ) -> Option<LockConflict> {
        let kind = match request {
            LockRequestKind::Read => LockKind::Read,
            LockRequestKind::Write => LockKind::Write,
            LockRequestKind::Unlock => return None,
        };
        self.by_inode
            .get(&inode_id)?
            .find_conflict(owner, kind, range)
    }

    /// Attempts to apply a non-blocking `Read`, `Write`, or `Unlock` request.
    pub fn try_set_lock(
        &mut self,
        inode_id: K,
        owner: PosixLockOwner,
        request: LockRequestKind,
        range: ByteRange,
    ) -> PosixSetOutcome {
        let kind_opt = match request {
            LockRequestKind::Read => Some(LockKind::Read),
            LockRequestKind::Write => Some(LockKind::Write),
            LockRequestKind::Unlock => None,
        };

        if let Some(kind) = kind_opt
            && let Some(inode_locks) = self.by_inode.get(&inode_id)
            && inode_locks.find_conflict(owner, kind, range).is_some()
        {
            return PosixSetOutcome {
                applied: false,
                wake_waiters: false,
            };
        }

        let wake_waiters = if let Some(inode_locks) = self.by_inode.get_mut(&inode_id) {
            let woke = inode_locks.apply_owner(owner, kind_opt, range);
            let owner_still_holds = inode_locks.by_owner.contains_key(&owner);
            if inode_locks.is_empty() {
                self.by_inode.remove(&inode_id);
            }
            if owner_still_holds {
                self.by_owner.entry(owner).or_default().insert(inode_id);
            } else {
                self.remove_owner_index(owner, inode_id);
            }
            woke
        } else if let Some(kind) = kind_opt {
            let mut inode_locks = InodePosixLocks::default();
            let _ = inode_locks.apply_owner(owner, Some(kind), range);
            self.by_inode.insert(inode_id, inode_locks);
            self.by_owner.entry(owner).or_default().insert(inode_id);
            false
        } else {
            false
        };

        PosixSetOutcome {
            applied: true,
            wake_waiters,
        }
    }

    /// Releases all locks held by `owner` on `inode_id` (used when a process
    /// closes any fd referencing `inode_id`).
    pub fn release_owner_inode(&mut self, owner: PosixLockOwner, inode_id: K) -> bool {
        let mut woke = false;
        if let Some(inode_locks) = self.by_inode.get_mut(&inode_id) {
            woke = inode_locks.release_owner(owner);
            if inode_locks.is_empty() {
                self.by_inode.remove(&inode_id);
            }
        }
        self.remove_owner_index(owner, inode_id);
        woke
    }

    /// Releases all locks held by `owner` across all inodes (process exit or
    /// final `OpenFile` drop for OFD locks).
    pub fn release_owner(&mut self, owner: PosixLockOwner) -> bool {
        let Some(inodes) = self.by_owner.remove(&owner) else {
            return false;
        };
        let mut woke = false;
        for inode_id in inodes {
            if let Some(inode_locks) = self.by_inode.get_mut(&inode_id) {
                woke |= inode_locks.release_owner(owner);
                if inode_locks.is_empty() {
                    self.by_inode.remove(&inode_id);
                }
            }
        }
        woke
    }

    fn remove_owner_index(&mut self, owner: PosixLockOwner, inode_id: K) {
        if let Some(set) = self.by_owner.get_mut(&owner) {
            set.remove(&inode_id);
            if set.is_empty() {
                self.by_owner.remove(&owner);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_flock_round_trip_and_ofd_pid_validation() {
        let raw = RawFlock {
            l_type: F_WRLCK,
            l_whence: SEEK_CUR,
            l_start: -16,
            l_len: 32,
            l_pid: 42,
        };
        let bytes = raw.to_le_bytes();
        assert_eq!(bytes.len(), RAW_FLOCK_SIZE);
        assert_eq!(RawFlock::from_le_bytes(bytes), raw);
        assert_eq!(decode_lock_request(&raw, false), Ok(LockRequestKind::Write));
        assert_eq!(
            decode_lock_request(&raw, true),
            Err(PosixLockError::InvalidValue)
        );
        let ofd = RawFlock { l_pid: 0, ..raw };
        assert_eq!(decode_lock_request(&ofd, true), Ok(LockRequestKind::Write));
        assert_eq!(
            prepare_fcntl_lock(F_SETLK, bytes, 0, 0, 100),
            Err(PrepareLockError::BadAccessMode)
        );
        assert_eq!(
            prepare_fcntl_lock(F_SETLK, bytes, 2, 32, 100),
            Ok(PreparedLockReq {
                cmd: FcntlLockCmd {
                    is_ofd: false,
                    is_get: false,
                    is_wait: false,
                },
                req: LockRequestKind::Write,
                raw,
                range: ByteRange { start: 16, end: 47 },
            })
        );
        assert!(
            prepare_fcntl_lock(F_OFD_GETLK, ofd.to_le_bytes(), 0, 32, 100)
                .expect("ofd getlk")
                .cmd
                .is_ofd
        );
        assert_eq!(
            prepare_fcntl_lock(99, bytes, 2, 0, 100),
            Err(PrepareLockError::InvalidValue)
        );
    }

    #[test]
    fn fcntl_wrlck_requires_writable_access_mode() {
        let wr_posix = RawFlock {
            l_type: F_WRLCK,
            l_whence: SEEK_SET,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        };
        let bytes = wr_posix.to_le_bytes();
        assert_eq!(
            prepare_fcntl_lock(F_SETLKW, bytes, 0, 0, 0),
            Err(PrepareLockError::BadAccessMode)
        );
        assert_eq!(
            prepare_fcntl_lock(F_OFD_SETLKW, bytes, 0, 0, 0),
            Err(PrepareLockError::BadAccessMode)
        );
        assert_eq!(
            prepare_fcntl_lock(F_SETLKW, bytes, 2, 0, 0),
            Ok(PreparedLockReq {
                cmd: FcntlLockCmd {
                    is_ofd: false,
                    is_get: false,
                    is_wait: true,
                },
                req: LockRequestKind::Write,
                raw: wr_posix,
                range: ByteRange {
                    start: 0,
                    end: u64::MAX,
                },
            })
        );
        assert_eq!(
            prepare_fcntl_lock(F_OFD_SETLKW, bytes, 2, 0, 0),
            Ok(PreparedLockReq {
                cmd: FcntlLockCmd {
                    is_ofd: true,
                    is_get: false,
                    is_wait: true,
                },
                req: LockRequestKind::Write,
                raw: wr_posix,
                range: ByteRange {
                    start: 0,
                    end: u64::MAX,
                },
            })
        );
    }

    #[test]
    fn resolve_ranges_and_overflow_checks() {
        assert_eq!(
            resolve_lock_range(SEEK_SET, 10, 0, 0, 100),
            Ok(ByteRange {
                start: 10,
                end: u64::MAX
            })
        );
        assert_eq!(
            resolve_lock_range(SEEK_SET, 10, 5, 0, 100),
            Ok(ByteRange { start: 10, end: 14 })
        );
        assert_eq!(
            resolve_lock_range(SEEK_CUR, 20, -5, 10, 100),
            Ok(ByteRange { start: 25, end: 29 })
        );
        assert_eq!(
            resolve_lock_range(SEEK_END, 0, -1, 0, 50),
            Ok(ByteRange { start: 49, end: 49 })
        );
        assert_eq!(
            resolve_lock_range(SEEK_SET, -1, 4, 0, 100),
            Err(PosixLockError::InvalidValue)
        );
        assert_eq!(
            resolve_lock_range(SEEK_SET, 2, -5, 0, 100),
            Err(PosixLockError::InvalidValue)
        );
        assert_eq!(
            resolve_lock_range(SEEK_SET, i64::MAX, 2, 0, 100),
            Err(PosixLockError::Overflow)
        );
        assert_eq!(
            resolve_lock_range(99, 0, 1, 0, 100),
            Err(PosixLockError::InvalidValue)
        );
    }

    #[test]
    fn sqlite_style_byte_ranges_split_coalesce_and_conflict() {
        let mut tbl = PosixLockTable::<u64>::new();
        let p1 = PosixLockOwner::Process(100);
        let p2 = PosixLockOwner::Process(200);
        let ofd1 = PosixLockOwner::Ofd(1);

        let pending = ByteRange {
            start: 0x4000_0000,
            end: 0x4000_0000,
        };
        let reserved = ByteRange {
            start: 0x4000_0001,
            end: 0x4000_0001,
        };
        let shared = ByteRange {
            start: 0x4000_0002,
            end: 0x4000_01ff,
        };

        // p1 acquires shared read on PENDING + SHARED; p2 can also read.
        assert!(
            tbl.try_set_lock(7, p1, LockRequestKind::Read, shared)
                .applied
        );
        assert!(
            tbl.try_set_lock(7, p2, LockRequestKind::Read, shared)
                .applied
        );
        assert_eq!(tbl.get_lock(7, p1, LockRequestKind::Read, shared), None);

        // p1 acquires RESERVED write; p2 cannot write RESERVED or SHARED.
        assert!(
            tbl.try_set_lock(7, p1, LockRequestKind::Write, reserved)
                .applied
        );
        let conflict = tbl
            .get_lock(7, p2, LockRequestKind::Write, reserved)
            .expect("reserved conflict");
        assert_eq!(conflict.owner, p1);
        assert_eq!(conflict.kind, LockKind::Write);
        assert_eq!(conflict.to_raw_flock().l_pid, 100);
        assert!(
            !tbl.try_set_lock(7, p2, LockRequestKind::Write, shared)
                .applied
        );

        // Adjacent same-kind lock coalesces cleanly.
        assert!(
            tbl.try_set_lock(7, p1, LockRequestKind::Write, pending)
                .applied
        );
        let merged = tbl
            .get_lock(7, ofd1, LockRequestKind::Read, pending)
            .expect("ofd conflict");
        assert_eq!(
            merged.range,
            ByteRange {
                start: 0x4000_0000,
                end: 0x4000_0001
            }
        );

        // Downgrade Write -> Read wakes waiters and permits p2 to read.
        let down = tbl.try_set_lock(7, p1, LockRequestKind::Read, reserved);
        assert!(down.applied && down.wake_waiters);
        assert!(
            tbl.try_set_lock(7, p2, LockRequestKind::Read, reserved)
                .applied
        );

        // Split by unlocking the middle byte of p1's range [10..=20].
        assert!(
            tbl.try_set_lock(
                9,
                p1,
                LockRequestKind::Write,
                ByteRange { start: 10, end: 20 }
            )
            .applied
        );
        let split = tbl.try_set_lock(
            9,
            p1,
            LockRequestKind::Unlock,
            ByteRange { start: 14, end: 16 },
        );
        assert!(split.applied && split.wake_waiters);
        assert_eq!(
            tbl.get_lock(
                9,
                p2,
                LockRequestKind::Write,
                ByteRange { start: 14, end: 16 }
            ),
            None
        );
        assert!(
            tbl.get_lock(
                9,
                p2,
                LockRequestKind::Write,
                ByteRange { start: 10, end: 13 }
            )
            .is_some()
        );
        assert!(
            tbl.get_lock(
                9,
                p2,
                LockRequestKind::Write,
                ByteRange { start: 17, end: 20 }
            )
            .is_some()
        );

        // OFD conflicts report l_pid = -1.
        assert!(
            tbl.try_set_lock(
                9,
                ofd1,
                LockRequestKind::Write,
                ByteRange { start: 14, end: 16 }
            )
            .applied
        );
        let ofd_conflict = tbl
            .get_lock(
                9,
                p2,
                LockRequestKind::Read,
                ByteRange { start: 15, end: 15 },
            )
            .expect("ofd conflict");
        assert_eq!(ofd_conflict.to_raw_flock().l_pid, -1);

        // Closing inode 7 for p1 releases p1 on 7 only, leaving inode 9 intact.
        assert!(tbl.release_owner_inode(p1, 7));
        assert_eq!(tbl.get_lock(7, p2, LockRequestKind::Write, pending), None);
        assert!(
            tbl.get_lock(
                9,
                p2,
                LockRequestKind::Write,
                ByteRange { start: 10, end: 10 }
            )
            .is_some()
        );

        // Process exit releases p1 across all inodes; OFD owner remains until dropped.
        assert!(tbl.release_owner(p1));
        assert!(tbl.release_owner(p2));
        assert!(tbl.release_owner(ofd1));
        assert_eq!(tbl.active_inodes(), 0);
        assert_eq!(tbl.active_owners(), 0);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_resolve_lock_range_never_panics_and_is_ordered() {
        let whence: i16 = kani::any();
        let l_start: i64 = kani::any();
        let l_len: i64 = kani::any();
        let file_pos: u64 = kani::any();
        let file_size: u64 = kani::any();

        if let Ok(r) = resolve_lock_range(whence, l_start, l_len, file_pos, file_size) {
            assert!(r.start <= r.end);
            assert!(r.start <= i64::MAX as u64);
            assert!(r.end == u64::MAX || r.end <= i64::MAX as u64);
            assert!(r.overlaps(r));
        }
    }

    #[kani::proof]
    fn kani_raw_flock_bytes_round_trip() {
        let raw = RawFlock {
            l_type: kani::any(),
            l_whence: kani::any(),
            l_start: kani::any(),
            l_len: kani::any(),
            l_pid: kani::any(),
        };
        let decoded = RawFlock::from_le_bytes(raw.to_le_bytes());
        assert_eq!(decoded, raw);
    }

    #[kani::proof]
    fn kani_byte_range_overlaps_symmetric() {
        let a_s: u64 = kani::any();
        let a_e: u64 = kani::any();
        let b_s: u64 = kani::any();
        let b_e: u64 = kani::any();
        let a = ByteRange {
            start: a_s,
            end: a_e,
        };
        let b = ByteRange {
            start: b_s,
            end: b_e,
        };
        assert_eq!(a.overlaps(b), b.overlaps(a));
    }
}
