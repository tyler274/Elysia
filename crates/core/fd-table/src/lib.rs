//! Pure-safe POSIX file descriptor table core and generation-tagged
//! descriptor reservations.
//!
//! No `OpenFile`, `SpinLock`, or `Pod` dependencies live here; the kernel
//! facade instantiates [`FdTable`] with `Arc<OpenFile>` and adds `Pod`
//! user-copy glue for `Fd`.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

#[cfg(kani)]
mod kani_proofs;

pub mod reservation;

use alloc::vec::Vec;
use security::capsicum::{CapError, FdRights, Rights};

pub use reservation::{ReservationStore, ReservationToken, Reservations, ReservedGuard};

/// Default per-process `RLIMIT_NOFILE` descriptor limit.
pub const DEFAULT_NOFILE_LIMIT: usize = 1024;
/// Hard ceiling on file descriptors per table.
pub const MAX_FDS: usize = 65536;
/// Standard sentinel meaning "current working directory" in `*at` syscalls.
pub const AT_FDCWD: i32 = -100;

bitflags::bitflags! {
    /// Per-descriptor flags (not shared across `dup`ed file descriptions).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct FdFlags: u32 {
        /// Close-on-exec flag (`FD_CLOEXEC`).
        const CLOEXEC = 1;
    }

    /// Flags accepted by Linux `close_range(2)` (including v7.4 extensions).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct CloseRangeFlags: u32 {
        /// Unshare the descriptor table before modifying entries.
        const CLOSE_RANGE_UNSHARE = 1 << 1;
        /// Set `FD_CLOEXEC` instead of closing descriptors.
        const CLOSE_RANGE_CLOEXEC = 1 << 2;
        /// Invert `[first, last]` so descriptors outside the range are targeted.
        const CLOSE_RANGE_EXCEPT = 1 << 3;
        /// Close only descriptors carrying `FD_CLOEXEC`.
        const CLOSE_RANGE_CLOEXEC_ONLY = 1 << 4;
    }
}

/// Validated `close_range(2)` request plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloseRangePlan {
    /// Inclusive start of range.
    pub first: u32,
    /// Inclusive end of range.
    pub last: u32,
    /// Unshare the descriptor table before modifying entries (`CLOSE_RANGE_UNSHARE`).
    pub unshare: bool,
    /// Target descriptors outside `[first, last]` instead of inside.
    pub except: bool,
    /// Close only descriptors with `FD_CLOEXEC`.
    pub cloexec_only: bool,
    /// Set `FD_CLOEXEC` instead of closing.
    pub set_cloexec: bool,
}

/// Validates raw `close_range(first, last, flags)` arguments per Linux v7.4 `fs/file.c`.
pub fn parse_close_range(
    first: u32,
    last: u32,
    raw_flags: i32,
) -> Result<CloseRangePlan, FdTableError> {
    let flags = CloseRangeFlags::from_bits(raw_flags as u32).ok_or(FdTableError::InvalidValue)?;
    if flags
        .contains(CloseRangeFlags::CLOSE_RANGE_CLOEXEC | CloseRangeFlags::CLOSE_RANGE_CLOEXEC_ONLY)
        || first > last
    {
        return Err(FdTableError::InvalidValue);
    }
    Ok(CloseRangePlan {
        first,
        last,
        unshare: flags.contains(CloseRangeFlags::CLOSE_RANGE_UNSHARE),
        except: flags.contains(CloseRangeFlags::CLOSE_RANGE_EXCEPT),
        cloexec_only: flags.contains(CloseRangeFlags::CLOSE_RANGE_CLOEXEC_ONLY),
        set_cloexec: flags.contains(CloseRangeFlags::CLOSE_RANGE_CLOEXEC),
    })
}

/// Pure-safe ownership state machine for a potentially shared [`FdTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdTableOwner {
    owners: usize,
}

impl Default for FdTableOwner {
    fn default() -> Self {
        Self::new()
    }
}

impl FdTableOwner {
    /// Creates an ownership counter initialized to a single owner (`1`).
    #[must_use]
    pub const fn new() -> Self {
        Self { owners: 1 }
    }

    /// Returns the current number of active handles sharing the table.
    #[must_use]
    pub const fn count(self) -> usize {
        self.owners
    }

    /// Records a new handle sharing the table (saturating at `usize::MAX`).
    ///
    /// Once drained (`count() == 0`), ownership is terminal and cannot be
    /// resurrected; this returns `false` without incrementing.
    pub fn acquire(&mut self) -> bool {
        if self.owners == 0 {
            return false;
        }
        self.owners = self.owners.saturating_add(1);
        true
    }

    /// Detaches one owner when `count() > 1`, returning `true` when the caller
    /// should clone into a fresh table (`owners == 1`). Returns `false` if this
    /// handle is already the sole owner (`count() <= 1`).
    pub fn split_for_unshare(&mut self) -> bool {
        if self.owners > 1 {
            self.owners -= 1;
            true
        } else {
            false
        }
    }

    /// Releases one owner without underflowing. Returns `true` iff this release
    /// dropped the count from `1` to `0` (meaning the caller must drain the table).
    pub fn release(&mut self) -> bool {
        if self.owners == 0 {
            return false;
        }
        self.owners -= 1;
        self.owners == 0
    }
}

/// Errors produced by pure-safe [`FdTable`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdTableError {
    /// Invalid or closed file descriptor number (`EBADF`).
    BadFd,
    /// Slot is currently reserved by an in-flight operation (`EBUSY`).
    InUse,
    /// Descriptor limit reached (`EMFILE`).
    TooManyFiles,
    /// Invalid argument (`EINVAL`).
    InvalidValue,
    /// Capsicum capability check failed.
    Capability(CapError),
}

/// One installed slot inside an [`FdTable`].
#[derive(Clone, Debug)]
pub struct FdSlot<F> {
    /// Underlying open file handle.
    pub file: F,
    /// Descriptor flags (`FD_CLOEXEC`).
    pub flags: FdFlags,
    /// Capsicum rights attached to this descriptor.
    pub rights: FdRights,
}

/// Generic POSIX file-descriptor table with `RLIMIT_NOFILE` enforcement,
/// compact occupied/reserved bitmap allocation (`O(N/64)` scans), `O(1)`
/// open-descriptor counting, and generation-tagged reservations.
pub struct FdTable<F> {
    entries: Vec<Option<FdSlot<F>>>,
    /// Bit `i` is `1` iff slot `i` is installed or reserved.
    used_bits: Vec<u64>,
    /// Number of currently installed (non-reserved) descriptors.
    open_count: usize,
    reservations: Reservations,
    next_fd_hint: usize,
    nofile_limit: usize,
}

impl<F: Clone> Clone for FdTable<F> {
    /// Copies installed descriptors into a fresh table generation without
    /// inheriting in-flight reservations.
    fn clone(&self) -> Self {
        let mut used_bits = self.used_bits.clone();
        for &idx in self.reservations.indices() {
            if let Some(w) = used_bits.get_mut(idx >> 6) {
                *w &= !(1u64 << (idx & 63));
            }
        }
        Self {
            entries: self.entries.clone(),
            used_bits,
            open_count: self.open_count,
            next_fd_hint: self
                .reservations
                .min_index()
                .map_or(self.next_fd_hint, |idx| self.next_fd_hint.min(idx)),
            reservations: Reservations::new(),
            nofile_limit: self.nofile_limit,
        }
    }
}

impl<F> Default for FdTable<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F> FdTable<F> {
    /// Creates an empty descriptor table with [`DEFAULT_NOFILE_LIMIT`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            used_bits: Vec::new(),
            open_count: 0,
            reservations: Reservations::new(),
            next_fd_hint: 0,
            nofile_limit: DEFAULT_NOFILE_LIMIT,
        }
    }

    #[inline]
    fn ensure_bit_len(&mut self, slot_len: usize) {
        let needed = slot_len.div_ceil(64);
        if self.used_bits.len() < needed {
            self.used_bits.resize(needed, 0);
        }
    }

    #[inline]
    fn set_used(&mut self, idx: usize) {
        self.ensure_bit_len(idx + 1);
        self.used_bits[idx >> 6] |= 1u64 << (idx & 63);
    }

    #[inline]
    fn clear_used(&mut self, idx: usize) {
        if let Some(w) = self.used_bits.get_mut(idx >> 6) {
            *w &= !(1u64 << (idx & 63));
        }
    }

    #[inline]
    fn is_used(&self, idx: usize) -> bool {
        self.used_bits
            .get(idx >> 6)
            .is_some_and(|&w| (w & (1u64 << (idx & 63))) != 0)
    }

    #[inline]
    fn find_free_in_words(words: &[u64], start_idx: usize, limit: usize) -> Option<usize> {
        let mut word_idx = start_idx >> 6;
        if word_idx >= words.len() {
            return None;
        }
        let bit_offset = start_idx & 63;
        let first_mask = (1u64 << bit_offset) - 1;
        let masked = words[word_idx] | first_mask;
        if masked != u64::MAX {
            let idx = (word_idx << 6) + (masked.trailing_ones() as usize);
            return (idx < limit).then_some(idx);
        }
        word_idx += 1;
        while word_idx < words.len() {
            let w = words[word_idx];
            if w != u64::MAX {
                let idx = (word_idx << 6) + (w.trailing_ones() as usize);
                return (idx < limit).then_some(idx);
            }
            word_idx += 1;
        }
        None
    }

    #[inline]
    fn find_free_from(&self, start_idx: usize, limit: usize) -> Option<usize> {
        if start_idx >= limit {
            return None;
        }
        if let Some(idx) = Self::find_free_in_words(&self.used_bits, start_idx, limit) {
            return Some(idx);
        }
        let next = self.entries.len().max(start_idx);
        (next < limit).then_some(next)
    }

    #[inline]
    fn effective_limit(&self) -> usize {
        self.nofile_limit.min(MAX_FDS)
    }

    /// Updates `RLIMIT_NOFILE`, clamped to [`MAX_FDS`].
    pub fn set_nofile_limit(&mut self, limit: u64) {
        self.nofile_limit = usize::try_from(limit).unwrap_or(MAX_FDS).min(MAX_FDS);
    }

    /// Returns a shared reference to the installed slot for `fd`.
    #[must_use]
    pub fn slot(&self, fd: i32) -> Option<&FdSlot<F>> {
        let idx = usize::try_from(fd).ok()?;
        self.entries.get(idx).and_then(Option::as_ref)
    }

    /// Returns a mutable reference to the installed slot for `fd`.
    pub fn slot_mut(&mut self, fd: i32) -> Option<&mut FdSlot<F>> {
        let idx = usize::try_from(fd).ok()?;
        self.entries.get_mut(idx).and_then(Option::as_mut)
    }

    /// Returns a cloned file handle if `fd` is installed.
    #[must_use]
    pub fn get(&self, fd: i32) -> Option<F>
    where
        F: Clone,
    {
        self.slot(fd).map(|s| s.file.clone())
    }

    /// Returns a cloned file handle after checking Capsicum `needed` rights.
    pub fn get_checked(&self, fd: i32, needed: Rights) -> Result<F, FdTableError>
    where
        F: Clone,
    {
        let entry = self.slot(fd).ok_or(FdTableError::BadFd)?;
        entry
            .rights
            .check(needed)
            .map_err(FdTableError::Capability)?;
        Ok(entry.file.clone())
    }

    /// Returns the Capsicum rights of `fd`.
    pub fn rights(&self, fd: i32) -> Result<FdRights, FdTableError> {
        Ok(self.slot(fd).ok_or(FdTableError::BadFd)?.rights)
    }

    /// Returns mutable access to the Capsicum rights of `fd`.
    pub fn rights_mut(&mut self, fd: i32) -> Result<&mut FdRights, FdTableError> {
        Ok(&mut self.slot_mut(fd).ok_or(FdTableError::BadFd)?.rights)
    }

    /// Returns whether `idx` is neither installed nor reserved.
    #[must_use]
    #[inline]
    pub fn is_free(&self, idx: usize) -> bool {
        !self.is_used(idx)
    }

    /// Finds the lowest free descriptor number within `RLIMIT_NOFILE`.
    pub fn find_free_fd(&mut self) -> Result<i32, FdTableError> {
        let limit = self.effective_limit();
        let idx = self
            .find_free_from(self.next_fd_hint, limit)
            .ok_or(FdTableError::TooManyFiles)?;
        self.next_fd_hint = idx + 1;
        Ok(idx as i32)
    }

    /// Inserts `slot` at an exact descriptor number `fd`.
    pub fn try_insert_at(
        &mut self,
        fd: i32,
        slot: FdSlot<F>,
    ) -> Result<Option<FdSlot<F>>, FdTableError> {
        let idx = usize::try_from(fd).map_err(|_| FdTableError::BadFd)?;
        if idx >= self.effective_limit() {
            return Err(FdTableError::BadFd);
        }
        if idx < self.entries.len() && self.entries[idx].is_none() && self.is_used(idx) {
            return Err(FdTableError::InUse);
        }
        if idx >= self.entries.len() {
            self.entries.resize_with(idx + 1, || None);
            self.ensure_bit_len(idx + 1);
        }
        let old = self.entries[idx].replace(slot);
        if old.is_none() {
            self.open_count += 1;
            self.set_used(idx);
        }
        Ok(old)
    }

    /// Inserts a file at the lowest free slot with explicit flags and rights.
    pub fn insert_with_flags_and_rights(
        &mut self,
        file: F,
        flags: FdFlags,
        rights: FdRights,
    ) -> Result<i32, FdTableError> {
        let fd = self.find_free_fd()?;
        let idx = fd as usize;
        if idx >= self.entries.len() {
            self.entries.resize_with(idx + 1, || None);
        }
        self.entries[idx] = Some(FdSlot {
            file,
            flags,
            rights,
        });
        self.open_count += 1;
        self.set_used(idx);
        Ok(fd)
    }

    /// Inserts `file` at the lowest free slot `>= min_fd` with `rights`.
    pub fn insert_above(
        &mut self,
        min_fd: i32,
        file: F,
        rights: FdRights,
    ) -> Result<i32, FdTableError> {
        let start_idx = usize::try_from(min_fd).map_err(|_| FdTableError::InvalidValue)?;
        let limit = self.effective_limit();
        if start_idx >= limit {
            return Err(FdTableError::InvalidValue);
        }
        let idx = self
            .find_free_from(start_idx, limit)
            .ok_or(FdTableError::TooManyFiles)?;
        if idx >= self.entries.len() {
            self.entries.resize_with(idx + 1, || None);
        }
        self.entries[idx] = Some(FdSlot {
            file,
            flags: FdFlags::default(),
            rights,
        });
        self.open_count += 1;
        self.set_used(idx);
        Ok(idx as i32)
    }

    /// Inserts `flags` on `fd`.
    pub fn add_flags(&mut self, fd: i32, flags: FdFlags) -> Result<(), FdTableError> {
        self.slot_mut(fd)
            .ok_or(FdTableError::BadFd)?
            .flags
            .insert(flags);
        Ok(())
    }

    /// Removes `flags` from `fd`.
    pub fn remove_flags(&mut self, fd: i32, flags: FdFlags) -> Result<(), FdTableError> {
        self.slot_mut(fd)
            .ok_or(FdTableError::BadFd)?
            .flags
            .remove(flags);
        Ok(())
    }

    /// Marks every currently open descriptor in `[first, last]` as `CLOEXEC`.
    pub fn set_cloexec_range(&mut self, first: u32, last: u32) {
        self.set_cloexec_range_filtered(first, last, false);
    }

    /// Marks every currently open descriptor inside `[first, last]` (or outside
    /// `[first, last]` when `except` is `true`, matching Linux v7.4
    /// `CLOSE_RANGE_EXCEPT`) as `CLOEXEC`.
    pub fn set_cloexec_range_filtered(&mut self, first: u32, last: u32, except: bool) {
        for (idx, entry) in self.entries.iter_mut().enumerate() {
            let Some(e) = entry.as_mut() else {
                continue;
            };
            let fd = match u32::try_from(idx) {
                Ok(v) => v,
                Err(_) => break,
            };
            let in_range = fd >= first && fd <= last;
            if in_range != except {
                e.flags.insert(FdFlags::CLOEXEC);
            }
        }
    }

    /// Removes and returns all installed files in `[first, last]`.
    pub fn remove_range(&mut self, first: u32, last: u32) -> Vec<F> {
        self.remove_range_filtered(first, last, false, false)
    }

    /// Removes and returns installed files selected by `[first, last]`,
    /// `except` (Linux v7.4 `CLOSE_RANGE_EXCEPT`), and `cloexec_only` (Linux
    /// v7.4 `CLOSE_RANGE_CLOEXEC_ONLY`), in highest-fd-first order matching
    /// Linux `fs/file.c:__range_close`.
    pub fn remove_range_filtered(
        &mut self,
        first: u32,
        last: u32,
        except: bool,
        cloexec_only: bool,
    ) -> Vec<F> {
        self.remove_range_pairs(first, last, except, cloexec_only)
            .into_iter()
            .map(|(_, file)| file)
            .collect()
    }

    /// Removes and returns `(fd, file)` pairs selected by `[first, last]`,
    /// `except`, and `cloexec_only`, in highest-fd-first order.
    pub fn remove_range_pairs(
        &mut self,
        first: u32,
        last: u32,
        except: bool,
        cloexec_only: bool,
    ) -> Vec<(i32, F)> {
        let table_len = self.entries.len();
        if table_len == 0 {
            return Vec::new();
        }
        let max_idx = if except {
            table_len - 1
        } else {
            let start = first as usize;
            if start >= table_len {
                return Vec::new();
            }
            (last as usize).min(table_len - 1)
        };
        let min_idx = if except { 0 } else { first as usize };
        let mut files = Vec::new();
        for idx in (min_idx..=max_idx).rev() {
            let fd = idx as u32;
            let in_range = fd >= first && fd <= last;
            if in_range == except {
                continue;
            }
            if cloexec_only {
                let is_cloexec = self.entries[idx]
                    .as_ref()
                    .is_some_and(|s| s.flags.contains(FdFlags::CLOEXEC));
                if !is_cloexec {
                    continue;
                }
            }
            if let Some(file) = self.remove(idx as i32) {
                files.push((idx as i32, file));
            }
        }
        files
    }

    /// Removes and returns the installed file at `fd`.
    pub fn remove(&mut self, fd: i32) -> Option<F> {
        let idx = usize::try_from(fd).ok()?;
        if let Some(slot) = self.entries.get_mut(idx)
            && let Some(old) = slot.take()
        {
            self.open_count -= 1;
            self.clear_used(idx);
            self.next_fd_hint = self.next_fd_hint.min(idx);
            return Some(old.file);
        }
        None
    }

    /// Collects and removes all installed descriptors marked `CLOEXEC`.
    pub fn take_cloexec_entries(&mut self) -> Vec<F> {
        let mut removed = Vec::new();
        for (idx, entry) in self.entries.iter_mut().enumerate() {
            if entry
                .as_ref()
                .is_some_and(|e| e.flags.contains(FdFlags::CLOEXEC))
                && let Some(old) = entry.take()
            {
                self.open_count -= 1;
                if let Some(w) = self.used_bits.get_mut(idx >> 6) {
                    *w &= !(1u64 << (idx & 63));
                }
                self.next_fd_hint = self.next_fd_hint.min(idx);
                removed.push(old.file);
            }
        }
        removed
    }

    /// Reserves the lowest free descriptor number under this table's generation.
    pub fn reserve(&mut self) -> Result<ReservationToken, FdTableError> {
        let fd = self.find_free_fd()?;
        let idx = fd as usize;
        if idx >= self.entries.len() {
            self.entries.resize_with(idx + 1, || None);
        }
        self.set_used(idx);
        Ok(self.reservations.insert(idx))
    }

    /// Installs `file` at `token` if the table generation still matches.
    pub fn install_reserved(
        &mut self,
        token: ReservationToken,
        file: F,
        flags: FdFlags,
    ) -> Result<(), F> {
        let Some(idx) = self.reservations.take(token) else {
            return Err(file);
        };
        self.entries[idx] = Some(FdSlot {
            file,
            flags,
            rights: FdRights::UNLIMITED,
        });
        self.open_count += 1;
        Ok(())
    }

    /// Releases `token` without installing a file if the generation still matches.
    pub fn unreserve(&mut self, token: ReservationToken) {
        if let Some(idx) = self.reservations.take(token) {
            self.clear_used(idx);
            self.next_fd_hint = self.next_fd_hint.min(idx);
        }
    }

    /// Returns the number of currently installed descriptors (`O(1)`).
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.open_count
    }

    /// Returns whether no descriptors are installed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns all currently installed descriptor numbers in ascending order.
    ///
    /// Unlike [`Self::len`], which returns the count of installed descriptors,
    /// this includes sparse descriptors whose numeric value is `>= len()`.
    #[must_use]
    pub fn open_fds(&self) -> Vec<i32> {
        let mut out = Vec::with_capacity(self.open_count);
        for (word_idx, &word) in self.used_bits.iter().enumerate() {
            let mut bits = word;
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let idx = (word_idx << 6) + bit;
                if let Some(Some(_)) = self.entries.get(idx)
                    && let Ok(fd) = i32::try_from(idx)
                {
                    out.push(fd);
                }
            }
        }
        out
    }

    /// Iterates over all currently installed `(fd, &file)` entries in ascending order.
    pub fn iter_entries(&self) -> impl Iterator<Item = (i32, &F)> {
        let entries = &self.entries;
        self.used_bits
            .iter()
            .enumerate()
            .flat_map(move |(word_idx, &word)| {
                let mut bits = word;
                core::iter::from_fn(move || {
                    while bits != 0 {
                        let bit = bits.trailing_zeros() as usize;
                        bits &= bits - 1;
                        let idx = (word_idx << 6) + bit;
                        if let Some(Some(slot)) = entries.get(idx)
                            && let Ok(fd) = i32::try_from(idx)
                        {
                            return Some((fd, &slot.file));
                        }
                    }
                    None
                })
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_close_reuse_and_nofile_limit() {
        let mut t = FdTable::new();
        t.set_nofile_limit(3);
        assert_eq!(
            t.insert_with_flags_and_rights(10u32, FdFlags::empty(), FdRights::UNLIMITED),
            Ok(0)
        );
        assert_eq!(
            t.insert_with_flags_and_rights(20, FdFlags::CLOEXEC, FdRights::UNLIMITED),
            Ok(1)
        );
        assert_eq!(
            t.insert_with_flags_and_rights(30, FdFlags::empty(), FdRights::UNLIMITED),
            Ok(2)
        );
        assert_eq!(
            t.insert_with_flags_and_rights(40, FdFlags::empty(), FdRights::UNLIMITED),
            Err(FdTableError::TooManyFiles)
        );
        assert_eq!(t.remove(1), Some(20));
        assert_eq!(
            t.insert_with_flags_and_rights(25, FdFlags::empty(), FdRights::UNLIMITED),
            Ok(1)
        );
        assert_eq!(t.len(), 3);
    }

    #[test]
    fn reserve_clone_generation_isolation_and_cloexec_range() {
        let mut t = FdTable::new();
        let tok = t.reserve().unwrap();
        assert_eq!(tok.idx(), 0);
        // dup2-style insert refuses reserved slot
        let err = t.try_insert_at(
            0,
            FdSlot {
                file: 99u32,
                flags: FdFlags::empty(),
                rights: FdRights::UNLIMITED,
            },
        );
        assert!(matches!(err, Err(FdTableError::InUse)));

        // Clone gets a fresh generation and sees slot 0 as free.
        let mut forked = t.clone();
        assert_eq!(forked.install_reserved(tok, 1, FdFlags::empty()), Err(1));
        assert_eq!(
            forked.insert_with_flags_and_rights(2, FdFlags::empty(), FdRights::UNLIMITED),
            Ok(0)
        );

        t.install_reserved(tok, 1, FdFlags::empty()).unwrap();
        t.insert_with_flags_and_rights(3, FdFlags::empty(), FdRights::UNLIMITED)
            .unwrap();
        t.set_cloexec_range(0, 1);
        assert_eq!(t.take_cloexec_entries(), alloc::vec![1, 3]);
        assert!(t.is_empty());
    }

    #[test]
    fn close_range_v74_except_and_cloexec_only() {
        let mut t = FdTable::new();
        for fd in 0..=5 {
            let flags = if fd == 1 || fd == 4 {
                FdFlags::CLOEXEC
            } else {
                FdFlags::empty()
            };
            t.try_insert_at(
                fd,
                FdSlot {
                    file: fd as u32,
                    flags,
                    rights: FdRights::UNLIMITED,
                },
            )
            .unwrap();
        }

        // CLOSE_RANGE_CLOEXEC_ONLY inside [0, 3]: removes only fd 1.
        assert_eq!(t.remove_range_filtered(0, 3, false, true), alloc::vec![1]);
        assert!(t.slot(0).is_some() && t.slot(1).is_none() && t.slot(4).is_some());

        // CLOSE_RANGE_EXCEPT | CLOSE_RANGE_CLOEXEC_ONLY keeping [0, 2]: removes fd 4.
        assert_eq!(t.remove_range_filtered(0, 2, true, true), alloc::vec![4]);
        assert!(t.slot(4).is_none() && t.slot(5).is_some());

        // CLOSE_RANGE_EXCEPT | CLOSE_RANGE_CLOEXEC keeping [2, 3]: marks 0, 5.
        t.set_cloexec_range_filtered(2, 3, true);
        assert!(t.slot(0).unwrap().flags.contains(FdFlags::CLOEXEC));
        assert!(!t.slot(2).unwrap().flags.contains(FdFlags::CLOEXEC));
        assert!(!t.slot(3).unwrap().flags.contains(FdFlags::CLOEXEC));
        assert!(t.slot(5).unwrap().flags.contains(FdFlags::CLOEXEC));

        // CLOSE_RANGE_EXCEPT keeping [2, 2]: removes 5, 3, 0 in descending order.
        assert_eq!(
            t.remove_range_filtered(2, 2, true, false),
            alloc::vec![5, 3, 0]
        );
        assert_eq!(t.len(), 1);
        assert!(t.slot(2).is_some());

        // u32::MAX range sentinel (keep none when combined with EXCEPT).
        assert_eq!(
            t.remove_range_filtered(u32::MAX, u32::MAX, true, false),
            alloc::vec![2]
        );
        assert!(t.is_empty());
    }

    #[test]
    fn bitmap_word_boundaries_insert_above_replace_and_clone() {
        let mut t = FdTable::new();
        t.set_nofile_limit(200);
        // Fill slots 0..=130 crossing two 64-bit word boundaries (64, 128).
        for fd in 0..=130 {
            assert_eq!(
                t.insert_with_flags_and_rights(fd as u32, FdFlags::empty(), FdRights::UNLIMITED),
                Ok(fd)
            );
        }
        assert_eq!(t.len(), 131);

        // Replace an already-occupied slot without inflating open_count.
        let prev = t
            .try_insert_at(
                64,
                FdSlot {
                    file: 999,
                    flags: FdFlags::empty(),
                    rights: FdRights::UNLIMITED,
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(prev.file, 64);
        assert_eq!(t.len(), 131);

        // Punch holes at 63, 64, 127, 128 and verify insert_above finds exact lowest free fd.
        for fd in [63, 64, 127, 128] {
            assert!(t.remove(fd).is_some());
            assert!(t.is_free(fd as usize));
        }
        assert_eq!(t.len(), 127);
        assert_eq!(t.insert_above(62, 1001, FdRights::UNLIMITED), Ok(63));
        assert_eq!(t.insert_above(63, 1002, FdRights::UNLIMITED), Ok(64));
        assert_eq!(t.insert_above(65, 1003, FdRights::UNLIMITED), Ok(127));
        assert_eq!(t.insert_above(128, 1004, FdRights::UNLIMITED), Ok(128));
        assert_eq!(t.len(), 131);

        // Reserve at boundary slot 64 after removing it; clone clears reservation bit cleanly.
        assert!(t.remove(64).is_some());
        let tok = t.reserve().unwrap();
        assert_eq!(tok.idx(), 64);
        assert!(!t.is_free(64));
        assert_eq!(t.len(), 130);
        assert!(matches!(
            t.try_insert_at(
                64,
                FdSlot {
                    file: 7,
                    flags: FdFlags::empty(),
                    rights: FdRights::UNLIMITED,
                },
            ),
            Err(FdTableError::InUse)
        ));

        let mut forked = t.clone();
        assert!(forked.is_free(64));
        assert_eq!(forked.len(), 130);
        assert_eq!(forked.find_free_fd(), Ok(64));

        t.unreserve(tok);
        assert!(t.is_free(64));
        assert_eq!(t.insert_above(60, 1005, FdRights::UNLIMITED), Ok(64));
        assert_eq!(t.len(), 131);
    }

    #[test]
    fn open_fds_returns_sparse_descriptors_above_len() {
        let mut t = FdTable::new();
        t.set_nofile_limit(200);
        for fd in [0, 1, 2, 6, 81, 130] {
            t.try_insert_at(
                fd,
                FdSlot {
                    file: fd as u32,
                    flags: FdFlags::empty(),
                    rights: FdRights::UNLIMITED,
                },
            )
            .unwrap();
        }
        assert_eq!(t.len(), 6);
        assert_eq!(t.open_fds(), alloc::vec![0, 1, 2, 6, 81, 130]);

        // Reservations must not appear in open_fds().
        let tok = t.reserve().unwrap();
        assert_eq!(tok.idx(), 3);
        assert_eq!(t.open_fds(), alloc::vec![0, 1, 2, 6, 81, 130]);
        t.unreserve(tok);
    }

    #[test]
    fn parse_close_range_validates_flags_and_bounds() {
        let p = parse_close_range(
            3,
            10,
            (CloseRangeFlags::CLOSE_RANGE_EXCEPT | CloseRangeFlags::CLOSE_RANGE_CLOEXEC_ONLY).bits()
                as i32,
        )
        .unwrap();
        assert_eq!(
            p,
            CloseRangePlan {
                first: 3,
                last: 10,
                unshare: false,
                except: true,
                cloexec_only: true,
                set_cloexec: false,
            }
        );
        let u0 = parse_close_range(
            3,
            u32::MAX,
            CloseRangeFlags::CLOSE_RANGE_UNSHARE.bits() as i32,
        )
        .unwrap();
        assert!(u0.unshare && !u0.set_cloexec && !u0.except && !u0.cloexec_only);
        let u_clo = parse_close_range(
            3,
            10,
            (CloseRangeFlags::CLOSE_RANGE_UNSHARE | CloseRangeFlags::CLOSE_RANGE_CLOEXEC).bits()
                as i32,
        )
        .unwrap();
        assert!(u_clo.unshare && u_clo.set_cloexec && !u_clo.except && !u_clo.cloexec_only);
        let u_exc = parse_close_range(
            0,
            2,
            (CloseRangeFlags::CLOSE_RANGE_UNSHARE | CloseRangeFlags::CLOSE_RANGE_EXCEPT).bits()
                as i32,
        )
        .unwrap();
        assert!(u_exc.unshare && u_exc.except && !u_exc.set_cloexec && !u_exc.cloexec_only);
        let u_co = parse_close_range(
            3,
            10,
            (CloseRangeFlags::CLOSE_RANGE_UNSHARE | CloseRangeFlags::CLOSE_RANGE_CLOEXEC_ONLY)
                .bits() as i32,
        )
        .unwrap();
        assert!(u_co.unshare && u_co.cloexec_only && !u_co.set_cloexec && !u_co.except);
        assert_eq!(
            parse_close_range(
                0,
                5,
                (CloseRangeFlags::CLOSE_RANGE_UNSHARE
                    | CloseRangeFlags::CLOSE_RANGE_CLOEXEC
                    | CloseRangeFlags::CLOSE_RANGE_CLOEXEC_ONLY)
                    .bits() as i32,
            ),
            Err(FdTableError::InvalidValue)
        );
        assert_eq!(
            parse_close_range(
                0,
                5,
                (CloseRangeFlags::CLOSE_RANGE_CLOEXEC | CloseRangeFlags::CLOSE_RANGE_CLOEXEC_ONLY)
                    .bits() as i32,
            ),
            Err(FdTableError::InvalidValue)
        );
        assert_eq!(parse_close_range(6, 5, 0), Err(FdTableError::InvalidValue));
        assert_eq!(
            parse_close_range(0, 5, 1 << 20),
            Err(FdTableError::InvalidValue)
        );
    }

    #[test]
    fn fd_table_owner_lifecycle_rules() {
        let mut o = FdTableOwner::new();
        assert_eq!(o.count(), 1);
        assert!(!o.split_for_unshare());
        assert_eq!(o.count(), 1);
        assert!(o.acquire());
        assert_eq!(o.count(), 2);
        assert!(o.split_for_unshare());
        assert_eq!(o.count(), 1);
        assert!(o.acquire());
        assert_eq!(o.count(), 2);
        assert!(!o.release());
        assert_eq!(o.count(), 1);
        assert!(o.release());
        assert_eq!(o.count(), 0);
        assert!(!o.release());
        assert_eq!(o.count(), 0);
        assert!(!o.acquire());
        assert_eq!(o.count(), 0);
        assert!(!o.split_for_unshare());
        assert_eq!(o.count(), 0);
    }
}
