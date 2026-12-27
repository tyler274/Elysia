//! Pure-safe Linux `epoll` interest-table semantics and wire-layout helpers.
//!
//! No VFS, `OpenFile`, or async polling runtime lives here; the kernel facade
//! pairs [`EpollTable`] with its `OpenFile` handles and polls readiness futures.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod uring74;

use alloc::collections::BTreeMap;
use alloc::collections::btree_map::Entry;
use alloc::vec::Vec;

/// Upper exclusive bound for the `O(1)` dense FD slab in [`EpollTable`].
///
/// Keeps memory strictly bounded (at most 512 bytes for the occupancy bitmap);
/// negative FDs and FDs `>= DENSE_FD_LIMIT` fall through cleanly to the
/// single-lookup `BTreeMap` overflow map.
pub const DENSE_FD_LIMIT: i32 = 4096;

/// Register a target file descriptor on the epoll instance.
pub const EPOLL_CTL_ADD: i32 = 1;
/// Remove a target file descriptor from the epoll instance.
pub const EPOLL_CTL_DEL: i32 = 2;
/// Modify the event mask for a registered file descriptor.
pub const EPOLL_CTL_MOD: i32 = 3;
/// Close-on-exec flag for `epoll_create1`.
pub const EPOLL_CLOEXEC: u32 = 0x80000;

/// Errors returned by pure-safe `epoll` control operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpollError {
    /// Invalid `op`, `flags`, or `maxevents <= 0`.
    InvalidValue,
    /// `EPOLL_CTL_ADD` for an already-registered descriptor.
    AlreadyExists,
    /// `EPOLL_CTL_MOD`/`EPOLL_CTL_DEL` for an unregistered descriptor.
    NotFound,
}

/// Validates `epoll_create1` flags.
#[must_use]
pub const fn validate_create_flags(flags: u32) -> bool {
    flags & !EPOLL_CLOEXEC == 0
}

/// Validates `epoll_pwait` / `epoll_pwait2` `maxevents`.
#[must_use]
pub const fn validate_maxevents(maxevents: i32) -> Option<usize> {
    if maxevents > 0 {
        Some(maxevents as usize)
    } else {
        None
    }
}

/// Architecture-independent representation of a registered epoll event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpollEventDesc {
    /// Epoll event bitmask.
    pub events: u32,
    /// Opaque user data word returned unchanged on readiness.
    pub data: u64,
}

impl EpollEventDesc {
    /// Encodes as Linux x86_64 packed `struct epoll_event` (12 bytes).
    #[must_use]
    pub const fn to_x86_64_bytes(self) -> [u8; 12] {
        let e = self.events.to_le_bytes();
        let d = self.data.to_le_bytes();
        [
            e[0], e[1], e[2], e[3], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
        ]
    }

    /// Encodes as Linux aarch64 aligned `struct epoll_event` (16 bytes).
    #[must_use]
    pub const fn to_aarch64_bytes(self) -> [u8; 16] {
        let e = self.events.to_le_bytes();
        let d = self.data.to_le_bytes();
        [
            e[0], e[1], e[2], e[3], 0, 0, 0, 0, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
        ]
    }
}

/// Pure-safe interest table mapping raw file descriptors to `(event, handle)`.
///
/// Uses a bounded lazy dense slab + occupancy bitmap for `0 <= fd < DENSE_FD_LIMIT`
/// (`O(1)` `add`/`modify`/`remove`/`contains` and bitmap-accelerated `iter`), and
/// a single-lookup `BTreeMap` overflow map for sparse or negative descriptors.
pub struct EpollTable<T> {
    dense: Vec<Option<(EpollEventDesc, T)>>,
    dense_used: Vec<u64>,
    overflow: BTreeMap<i32, (EpollEventDesc, T)>,
    count: usize,
}

impl<T> Default for EpollTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> EpollTable<T> {
    /// Creates an empty epoll interest table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            dense: Vec::new(),
            dense_used: Vec::new(),
            overflow: BTreeMap::new(),
            count: 0,
        }
    }

    #[inline]
    fn dense_index(fd: i32) -> Option<usize> {
        if (0..DENSE_FD_LIMIT).contains(&fd) {
            Some(fd as usize)
        } else {
            None
        }
    }

    fn ensure_dense(&mut self, idx: usize) {
        if idx >= self.dense.len() {
            let new_len = (idx + 1).next_multiple_of(64).min(DENSE_FD_LIMIT as usize);
            self.dense.resize_with(new_len, || None);
            let words = new_len / 64;
            if words > self.dense_used.len() {
                self.dense_used.resize(words, 0);
            }
        }
    }

    #[inline]
    fn set_used(&mut self, idx: usize) {
        self.dense_used[idx / 64] |= 1u64 << (idx % 64);
    }

    #[inline]
    fn clear_used(&mut self, idx: usize) {
        self.dense_used[idx / 64] &= !(1u64 << (idx % 64));
    }

    /// Returns the number of registered file descriptors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.count
    }

    /// Returns whether no file descriptors are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns whether `fd` is currently registered.
    #[must_use]
    pub fn contains(&self, fd: i32) -> bool {
        if let Some(idx) = Self::dense_index(fd) {
            self.dense_used
                .get(idx / 64)
                .is_some_and(|&w| (w & (1u64 << (idx % 64))) != 0)
        } else {
            self.overflow.contains_key(&fd)
        }
    }

    /// Registers a new watch for `fd`.
    pub fn add(&mut self, fd: i32, event: EpollEventDesc, handle: T) -> Result<(), EpollError> {
        self.ctl(EPOLL_CTL_ADD, fd, || Ok((event, handle)))
    }

    /// Replaces the watch event and handle for an existing `fd`.
    pub fn modify(&mut self, fd: i32, event: EpollEventDesc, handle: T) -> Result<(), EpollError> {
        self.ctl(EPOLL_CTL_MOD, fd, || Ok((event, handle)))
    }

    /// Removes `fd` from the interest table.
    pub fn remove(&mut self, fd: i32) -> Result<(EpollEventDesc, T), EpollError> {
        if let Some(idx) = Self::dense_index(fd) {
            let slot = self.dense.get_mut(idx).ok_or(EpollError::NotFound)?;
            let prev = slot.take().ok_or(EpollError::NotFound)?;
            self.clear_used(idx);
            self.count -= 1;
            Ok(prev)
        } else {
            let prev = self.overflow.remove(&fd).ok_or(EpollError::NotFound)?;
            self.count -= 1;
            Ok(prev)
        }
    }

    /// Applies an `EPOLL_CTL_{ADD,MOD,DEL}` operation, lazily invoking
    /// `make_entry` only for `ADD`/`MOD` after precondition checks pass.
    pub fn ctl(
        &mut self,
        op: i32,
        fd: i32,
        make_entry: impl FnOnce() -> Result<(EpollEventDesc, T), EpollError>,
    ) -> Result<(), EpollError> {
        match op {
            EPOLL_CTL_ADD => {
                if let Some(idx) = Self::dense_index(fd) {
                    if self.contains(fd) {
                        return Err(EpollError::AlreadyExists);
                    }
                    let entry = make_entry()?;
                    self.ensure_dense(idx);
                    self.dense[idx] = Some(entry);
                    self.set_used(idx);
                    self.count += 1;
                    Ok(())
                } else {
                    match self.overflow.entry(fd) {
                        Entry::Occupied(_) => Err(EpollError::AlreadyExists),
                        Entry::Vacant(v) => {
                            let entry = make_entry()?;
                            v.insert(entry);
                            self.count += 1;
                            Ok(())
                        }
                    }
                }
            }
            EPOLL_CTL_MOD => {
                if let Some(idx) = Self::dense_index(fd) {
                    let Some(slot) = self.dense.get_mut(idx) else {
                        return Err(EpollError::NotFound);
                    };
                    if slot.is_none() {
                        return Err(EpollError::NotFound);
                    }
                    *slot = Some(make_entry()?);
                    Ok(())
                } else {
                    match self.overflow.entry(fd) {
                        Entry::Vacant(_) => Err(EpollError::NotFound),
                        Entry::Occupied(mut o) => {
                            o.insert(make_entry()?);
                            Ok(())
                        }
                    }
                }
            }
            EPOLL_CTL_DEL => {
                self.remove(fd)?;
                Ok(())
            }
            _ => Err(EpollError::InvalidValue),
        }
    }

    /// Iterates over all registered `(fd, event, handle)` triples in ascending `fd` order.
    pub fn iter(&self) -> impl Iterator<Item = (i32, EpollEventDesc, &T)> {
        let neg = self.overflow.range(..0).map(|(&fd, (ev, h))| (fd, *ev, h));
        let dense = DenseIter {
            dense: &self.dense,
            used: &self.dense_used,
            word_idx: 0,
            cur_word: self.dense_used.first().copied().unwrap_or(0),
        };
        let pos = self
            .overflow
            .range(DENSE_FD_LIMIT..)
            .map(|(&fd, (ev, h))| (fd, *ev, h));
        neg.chain(dense).chain(pos)
    }
}

struct DenseIter<'a, T> {
    dense: &'a [Option<(EpollEventDesc, T)>],
    used: &'a [u64],
    word_idx: usize,
    cur_word: u64,
}

impl<'a, T> Iterator for DenseIter<'a, T> {
    type Item = (i32, EpollEventDesc, &'a T);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.cur_word != 0 {
                let bit = self.cur_word.trailing_zeros() as usize;
                self.cur_word &= self.cur_word - 1;
                let idx = self.word_idx * 64 + bit;
                if let Some(Some((ev, h))) = self.dense.get(idx) {
                    return Some((idx as i32, *ev, h));
                }
            } else {
                self.word_idx += 1;
                self.cur_word = *self.used.get(self.word_idx)?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctl_add_mod_del_and_error_cases() {
        let mut table = EpollTable::new();
        assert!(validate_create_flags(EPOLL_CLOEXEC));
        assert!(!validate_create_flags(1));
        assert_eq!(validate_maxevents(0), None);
        assert_eq!(validate_maxevents(-1), None);
        assert_eq!(validate_maxevents(8), Some(8));

        let ev = EpollEventDesc {
            events: 0x1,
            data: 0xDEAD_BEEF_CAFE_BABE,
        };
        table.add(3, ev, 100u32).unwrap();
        assert_eq!(table.add(3, ev, 101), Err(EpollError::AlreadyExists));
        let ev2 = EpollEventDesc {
            events: 0x5,
            data: 42,
        };
        table.modify(3, ev2, 200).unwrap();
        assert_eq!(table.modify(9, ev2, 200), Err(EpollError::NotFound));
        assert_eq!(table.remove(3).unwrap(), (ev2, 200));
        assert_eq!(table.remove(3), Err(EpollError::NotFound));
        assert!(table.is_empty());
        assert_eq!(
            table.ctl(99, 3, || Ok((ev, 1))),
            Err(EpollError::InvalidValue)
        );
    }

    #[test]
    fn wire_encodings_match_linux_abi_sizes() {
        let ev = EpollEventDesc {
            events: 0x0011,
            data: 0x0102_0304_0506_0708,
        };
        let x = ev.to_x86_64_bytes();
        assert_eq!(x.len(), 12);
        assert_eq!(u32::from_le_bytes(x[0..4].try_into().unwrap()), 0x0011);
        assert_eq!(
            u64::from_le_bytes(x[4..12].try_into().unwrap()),
            0x0102_0304_0506_0708
        );
        let a = ev.to_aarch64_bytes();
        assert_eq!(a.len(), 16);
        assert_eq!(&a[4..8], &[0, 0, 0, 0]);
        assert_eq!(
            u64::from_le_bytes(a[8..16].try_into().unwrap()),
            0x0102_0304_0506_0708
        );
    }

    #[test]
    fn hybrid_dense_and_overflow_preserves_order_and_bounds() {
        let mut tbl = EpollTable::new();
        let ev = EpollEventDesc { events: 1, data: 9 };
        let fds = [i32::MAX, DENSE_FD_LIMIT, DENSE_FD_LIMIT - 1, 64, 0, -5];
        for (i, &fd) in fds.iter().enumerate() {
            tbl.add(fd, ev, i as u32).unwrap();
            assert!(tbl.contains(fd));
        }
        assert_eq!(tbl.len(), fds.len());
        let seen: alloc::vec::Vec<i32> = tbl.iter().map(|(fd, _, _)| fd).collect();
        assert_eq!(
            seen,
            [-5, 0, 64, DENSE_FD_LIMIT - 1, DENSE_FD_LIMIT, i32::MAX]
        );
        assert_eq!(tbl.add(0, ev, 99), Err(EpollError::AlreadyExists));
        assert_eq!(
            tbl.add(DENSE_FD_LIMIT, ev, 99),
            Err(EpollError::AlreadyExists)
        );
        assert_eq!(tbl.modify(123, ev, 1), Err(EpollError::NotFound));
        tbl.modify(DENSE_FD_LIMIT, EpollEventDesc { events: 2, data: 7 }, 42)
            .unwrap();
        assert_eq!(tbl.remove(64).unwrap().1, 3);
        assert!(!tbl.contains(64));
        assert_eq!(tbl.len(), fds.len() - 1);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_epoll_dense_boundary_and_flags() {
        let flags: u32 = kani::any();
        assert_eq!(validate_create_flags(flags), (flags & !EPOLL_CLOEXEC) == 0);
        let maxevents: i32 = kani::any();
        assert_eq!(validate_maxevents(maxevents).is_some(), maxevents > 0);
        let fd: i32 = kani::any();
        let dense = EpollTable::<u32>::dense_index(fd);
        assert_eq!(dense.is_some(), fd >= 0 && fd < DENSE_FD_LIMIT);
        if let Some(idx) = dense {
            let word = idx / 64;
            let bit = idx % 64;
            assert!(word < (DENSE_FD_LIMIT as usize) / 64);
            assert!(bit < 64);
            assert_eq!(word * 64 + bit, idx);
            let aligned = (idx + 1).next_multiple_of(64).min(DENSE_FD_LIMIT as usize);
            assert!(aligned > idx && aligned <= DENSE_FD_LIMIT as usize);
            assert_eq!(aligned % 64, 0);
        }
    }

    #[kani::proof]
    fn kani_epoll_wire_encoding_roundtrip() {
        let events: u32 = kani::any();
        let data: u64 = kani::any();
        let ev = EpollEventDesc { events, data };
        let x = ev.to_x86_64_bytes();
        assert_eq!(u32::from_le_bytes([x[0], x[1], x[2], x[3]]), events);
        assert_eq!(
            u64::from_le_bytes([x[4], x[5], x[6], x[7], x[8], x[9], x[10], x[11]]),
            data
        );
        let a = ev.to_aarch64_bytes();
        assert_eq!(u32::from_le_bytes([a[0], a[1], a[2], a[3]]), events);
        assert_eq!([a[4], a[5], a[6], a[7]], [0, 0, 0, 0]);
        assert_eq!(
            u64::from_le_bytes([a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]]),
            data
        );
    }
}
