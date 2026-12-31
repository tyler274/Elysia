//! Pure-safe Linux `epoll` interest-table semantics and wire-layout helpers.
//!
//! No VFS, `OpenFile`, or async polling runtime lives here; the kernel facade
//! pairs [`EpollTable`] with its `OpenFile` handles and polls readiness futures.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod uring74;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

/// Maximum nesting depth when polling an epoll descriptor registered inside another epoll.
pub const MAX_EPOLL_NEST_DEPTH: usize = 4;
/// Maximum total inner epoll tables and leaf poll futures expanded per nested epoll wait.
pub const MAX_EPOLL_NEST_NODES: usize = 64;

/// Bounded deduplicating traversal budget preventing exponential nested-`epoll` expansion.
#[derive(Debug)]
pub struct EpollNestBudget {
    visited: BTreeSet<usize>,
    remaining: usize,
}

impl Default for EpollNestBudget {
    fn default() -> Self {
        Self::new(MAX_EPOLL_NEST_NODES)
    }
}

/// Pure-safe admission predicate for nested `epoll` traversal.
#[must_use]
pub const fn can_enter_nest_table(depth: usize, remaining: usize, already_visited: bool) -> bool {
    depth < MAX_EPOLL_NEST_DEPTH && remaining > 0 && !already_visited
}

impl EpollNestBudget {
    /// Creates a budget allowing at most `max_nodes` expanded tables and leaf watches.
    #[must_use]
    pub fn new(max_nodes: usize) -> Self {
        Self {
            visited: BTreeSet::new(),
            remaining: max_nodes,
        }
    }

    /// Claims an inner `epoll` table identity at `depth` if within depth and node caps.
    pub fn enter_table(&mut self, table_id: usize, depth: usize) -> bool {
        if !can_enter_nest_table(depth, self.remaining, self.visited.contains(&table_id)) {
            return false;
        }
        self.visited.insert(table_id);
        self.remaining -= 1;
        true
    }

    /// Claims one leaf poll-future slot if it has not been visited and budget remains.
    pub fn take_leaf(&mut self, file_id: usize) -> bool {
        if self.remaining == 0 || !self.visited.insert(file_id) {
            return false;
        }
        self.remaining -= 1;
        true
    }
}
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
/// Readable data event bit (`EPOLLIN`).
pub const EPOLLIN: u32 = 0x0001;
/// Priority/out-of-band data ready bit (used by sockets and `/proc/self/mountinfo`).
pub const EPOLLPRI: u32 = 0x0002;
/// Writable space event bit (`EPOLLOUT`).
pub const EPOLLOUT: u32 = 0x0004;
/// Error condition bit (always reported even if not requested).
pub const EPOLLERR: u32 = 0x0008;
/// Hangup bit (always reported even if not requested).
pub const EPOLLHUP: u32 = 0x0010;
/// Event bits always monitored regardless of the requested mask.
pub const EPOLL_ALWAYS_MASK: u32 = EPOLLERR | EPOLLHUP;
/// Disable watch after delivering one event until re-armed by `EPOLL_CTL_MOD`.
pub const EPOLLONESHOT: u32 = 1 << 30;
/// Edge-triggered readiness reporting (`EPOLLET`).
pub const EPOLLET: u32 = 1 << 31;

/// Pure-safe per-watch readiness delivery state (`EPOLLET` / `EPOLLONESHOT`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct WatchState {
    epoch: u64,
    edge_latched: u32,
    edge_in_gen: Option<u64>,
    edge_out_gen: Option<u64>,
    disarmed: bool,
}

/// Evaluates whether a poll observation (`ready_bits == 0` when pending)
/// should deliver events to userspace, updating `edge_latched` / `disarmed`.
///
/// Pure-safe state transition shared by runtime code and formal proofs.
/// Clears edge-latched bits observed pending so a later transition re-triggers.
#[must_use]
pub const fn clear_edge_bits(edge_latched: u32, pending_bits: u32) -> u32 {
    edge_latched & !pending_bits
}

/// Evaluates an `EPOLL` watch outcome (`ready_bits` observed ready, `pending_bits`
/// observed not ready) for a single watch state.
#[must_use]
pub const fn eval_watch_delivery(
    reg_events: u32,
    ready_bits: u32,
    edge_latched: u32,
    disarmed: bool,
) -> (u32, u32, bool) {
    if disarmed {
        return (0, edge_latched, true);
    }
    if ready_bits == 0 {
        return (0, 0, false);
    }
    let interesting = ready_bits & (reg_events | EPOLL_ALWAYS_MASK);
    if interesting == 0 {
        return (0, edge_latched, false);
    }
    if (reg_events & EPOLLET) != 0 {
        let edge_new = interesting & !edge_latched;
        let next_latched = edge_latched | interesting;
        if edge_new == 0 {
            return (0, next_latched, false);
        }
        let next_disarmed = (reg_events & EPOLLONESHOT) != 0;
        (interesting, next_latched, next_disarmed)
    } else {
        let next_disarmed = (reg_events & EPOLLONESHOT) != 0;
        (interesting, edge_latched, next_disarmed)
    }
}

/// Action selected for `EPOLL_CTL_ADD` given slot occupancy and file identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpollAddAction {
    /// Slot is empty; insert a fresh watch entry.
    Insert,
    /// Slot holds a stale entry for a different open file; replace it in place.
    ReplaceStale,
    /// Slot already holds the same open file; fail with `AlreadyExists`.
    RejectExists,
}

/// Pure-safe decision predicate for `EPOLL_CTL_ADD` with stale-fd eviction.
#[must_use]
pub const fn classify_epoll_add(occupied: bool, same_file: bool) -> EpollAddAction {
    if !occupied {
        EpollAddAction::Insert
    } else if same_file {
        EpollAddAction::RejectExists
    } else {
        EpollAddAction::ReplaceStale
    }
}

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
    dense: Vec<Option<(EpollEventDesc, T, WatchState)>>,
    dense_used: Vec<u64>,
    overflow: BTreeMap<i32, (EpollEventDesc, T, WatchState)>,
    count: usize,
    next_gen: u64,
    change_gen: u64,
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
            next_gen: 1,
            change_gen: 0,
        }
    }

    #[inline]
    fn bump_change_gen(&mut self) {
        self.change_gen = self.change_gen.wrapping_add(1).max(1);
    }

    /// Returns a monotonic counter incremented on every table mutation.
    #[must_use]
    pub fn change_gen(&self) -> u64 {
        self.change_gen
    }

    fn alloc_state(&mut self) -> WatchState {
        let epoch = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        WatchState {
            epoch,
            edge_latched: 0,
            edge_in_gen: None,
            edge_out_gen: None,
            disarmed: false,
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

    /// Registers a watch for `fd`, replacing a stale entry when `!same_file(old, &handle)`.
    ///
    /// Returns `Ok(None)` on fresh insert, `Ok(Some(old))` when a stale entry for a
    /// different open file was evicted, and `Err(EpollError::AlreadyExists)` when the
    /// slot already tracks the same open file.
    pub fn add_or_replace_if(
        &mut self,
        fd: i32,
        event: EpollEventDesc,
        handle: T,
        same_file: impl FnOnce(&T, &T) -> bool,
    ) -> Result<Option<T>, EpollError> {
        if let Some(idx) = Self::dense_index(fd) {
            let occupied = self.dense.get(idx).is_some_and(Option::is_some);
            let is_same = occupied
                && self.dense[idx]
                    .as_ref()
                    .is_some_and(|(_, old, _)| same_file(old, &handle));
            match classify_epoll_add(occupied, is_same) {
                EpollAddAction::RejectExists => Err(EpollError::AlreadyExists),
                EpollAddAction::ReplaceStale => {
                    let st = self.alloc_state();
                    let old = self.dense[idx].replace((event, handle, st));
                    self.bump_change_gen();
                    Ok(old.map(|(_, h, _)| h))
                }
                EpollAddAction::Insert => {
                    let st = self.alloc_state();
                    self.ensure_dense(idx);
                    self.dense[idx] = Some((event, handle, st));
                    self.set_used(idx);
                    self.count += 1;
                    self.bump_change_gen();
                    Ok(None)
                }
            }
        } else {
            let occupied = self.overflow.contains_key(&fd);
            let is_same = occupied
                && self
                    .overflow
                    .get(&fd)
                    .is_some_and(|(_, old, _)| same_file(old, &handle));
            match classify_epoll_add(occupied, is_same) {
                EpollAddAction::RejectExists => Err(EpollError::AlreadyExists),
                EpollAddAction::ReplaceStale => {
                    let st = self.alloc_state();
                    let old = self.overflow.insert(fd, (event, handle, st));
                    self.bump_change_gen();
                    Ok(old.map(|(_, h, _)| h))
                }
                EpollAddAction::Insert => {
                    let st = self.alloc_state();
                    self.overflow.insert(fd, (event, handle, st));
                    self.count += 1;
                    self.bump_change_gen();
                    Ok(None)
                }
            }
        }
    }

    /// Removes `fd` only if it is currently registered and `pred(handle)` holds.
    pub fn remove_if(
        &mut self,
        fd: i32,
        pred: impl FnOnce(&T) -> bool,
    ) -> Option<(EpollEventDesc, T)> {
        if let Some(idx) = Self::dense_index(fd) {
            let matches = self
                .dense
                .get(idx)
                .and_then(Option::as_ref)
                .is_some_and(|(_, h, _)| pred(h));
            if !matches {
                return None;
            }
            let (ev, h, _st) = self.dense[idx].take()?;
            self.clear_used(idx);
            self.count -= 1;
            self.bump_change_gen();
            Some((ev, h))
        } else {
            let matches = self.overflow.get(&fd).is_some_and(|(_, h, _)| pred(h));
            if !matches {
                return None;
            }
            let (ev, h, _st) = self.overflow.remove(&fd)?;
            self.count -= 1;
            self.bump_change_gen();
            Some((ev, h))
        }
    }

    /// Replaces the watch event and handle for an existing `fd`.
    pub fn modify(&mut self, fd: i32, event: EpollEventDesc, handle: T) -> Result<(), EpollError> {
        self.ctl(EPOLL_CTL_MOD, fd, || Ok((event, handle)))
    }

    /// Removes `fd` from the interest table.
    pub fn remove(&mut self, fd: i32) -> Result<(EpollEventDesc, T), EpollError> {
        if let Some(idx) = Self::dense_index(fd) {
            let slot = self.dense.get_mut(idx).ok_or(EpollError::NotFound)?;
            let (ev, h, _st) = slot.take().ok_or(EpollError::NotFound)?;
            self.clear_used(idx);
            self.count -= 1;
            self.bump_change_gen();
            Ok((ev, h))
        } else {
            let (ev, h, _st) = self.overflow.remove(&fd).ok_or(EpollError::NotFound)?;
            self.count -= 1;
            self.bump_change_gen();
            Ok((ev, h))
        }
    }

    /// Replaces the watch event and handle for an existing `fd`, returning the previous handle.
    pub fn modify_replace(
        &mut self,
        fd: i32,
        event: EpollEventDesc,
        handle: T,
    ) -> Result<T, EpollError> {
        if let Some(idx) = Self::dense_index(fd) {
            if !self.dense.get(idx).is_some_and(Option::is_some) {
                return Err(EpollError::NotFound);
            }
            let st = self.alloc_state();
            let old = self.dense[idx].replace((event, handle, st));
            self.bump_change_gen();
            Ok(old.expect("checked occupied").1)
        } else {
            if !self.overflow.contains_key(&fd) {
                return Err(EpollError::NotFound);
            }
            let st = self.alloc_state();
            let old = self
                .overflow
                .insert(fd, (event, handle, st))
                .expect("checked occupied")
                .1;
            self.bump_change_gen();
            Ok(old)
        }
    }

    /// Records a poll outcome (`ready_bits == 0` when pending) for a snapshot watch generation.
    ///
    /// Returns the event mask to deliver to userspace (`0` if suppressed, stale, or disarmed).
    pub fn record_poll_outcome(&mut self, fd: i32, expected_gen: u64, ready_bits: u32) -> u32 {
        self.record_poll_outcome_masked(fd, expected_gen, ready_bits, 0)
    }

    /// Clears only `pending_bits` from `edge_latched` and evaluates `ready_bits`.
    ///
    /// Used for multi-flag `EPOLLET` watches where one flag (such as `POLLOUT`)
    /// remains latched while another flag (such as `POLLIN`) is still pending.
    pub fn record_poll_outcome_masked(
        &mut self,
        fd: i32,
        expected_gen: u64,
        ready_bits: u32,
        pending_bits: u32,
    ) -> u32 {
        self.record_poll_outcome_with_gens(fd, expected_gen, ready_bits, pending_bits, None, None)
    }

    /// Evaluates `ready_bits`/`pending_bits` and additionally re-arms `EPOLLET`
    /// `EPOLLIN`/`EPOLLOUT` latches when monotonic producer/consumer edge
    /// counters (`in_gen`/`out_gen`) advance since the previous delivery.
    pub fn record_poll_outcome_with_gens(
        &mut self,
        fd: i32,
        expected_gen: u64,
        ready_bits: u32,
        pending_bits: u32,
        in_gen: Option<u64>,
        out_gen: Option<u64>,
    ) -> u32 {
        let entry = if let Some(idx) = Self::dense_index(fd) {
            self.dense.get_mut(idx).and_then(|s| s.as_mut())
        } else {
            self.overflow.get_mut(&fd)
        };
        let Some((desc, _h, st)) = entry else {
            return 0;
        };
        if st.epoch != expected_gen {
            return 0;
        }
        let mut base_latched = if ready_bits == 0 && pending_bits == 0 {
            0
        } else {
            clear_edge_bits(st.edge_latched, pending_bits)
        };
        if pending_bits & EPOLLIN != 0 {
            st.edge_in_gen = None;
        }
        if pending_bits & EPOLLOUT != 0 {
            st.edge_out_gen = None;
        }
        if in_gen.is_some() && st.edge_in_gen != in_gen {
            base_latched &= !EPOLLIN;
        }
        if out_gen.is_some() && st.edge_out_gen != out_gen {
            base_latched &= !EPOLLOUT;
        }
        if ready_bits == 0 {
            st.edge_latched = base_latched;
            return 0;
        }
        let (deliver, next_latched, next_disarmed) =
            eval_watch_delivery(desc.events, ready_bits, base_latched, st.disarmed);
        st.edge_latched = next_latched;
        st.disarmed = next_disarmed;
        if deliver & EPOLLIN != 0 {
            st.edge_in_gen = in_gen;
        }
        if deliver & EPOLLOUT != 0 {
            st.edge_out_gen = out_gen;
        }
        deliver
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
                    let (ev, h) = make_entry()?;
                    let st = self.alloc_state();
                    self.ensure_dense(idx);
                    self.dense[idx] = Some((ev, h, st));
                    self.set_used(idx);
                    self.count += 1;
                    self.bump_change_gen();
                    Ok(())
                } else {
                    if self.overflow.contains_key(&fd) {
                        return Err(EpollError::AlreadyExists);
                    }
                    let (ev, h) = make_entry()?;
                    let st = self.alloc_state();
                    self.overflow.insert(fd, (ev, h, st));
                    self.count += 1;
                    self.bump_change_gen();
                    Ok(())
                }
            }
            EPOLL_CTL_MOD => {
                if let Some(idx) = Self::dense_index(fd) {
                    let has = self.dense.get(idx).is_some_and(Option::is_some);
                    if !has {
                        return Err(EpollError::NotFound);
                    }
                    let (ev, h) = make_entry()?;
                    let st = self.alloc_state();
                    self.dense[idx] = Some((ev, h, st));
                    self.bump_change_gen();
                    Ok(())
                } else {
                    if !self.overflow.contains_key(&fd) {
                        return Err(EpollError::NotFound);
                    }
                    let (ev, h) = make_entry()?;
                    let st = self.alloc_state();
                    self.overflow.insert(fd, (ev, h, st));
                    self.bump_change_gen();
                    Ok(())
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
        self.iter_with_state().map(|(fd, ev, h, _st)| (fd, ev, h))
    }

    /// Iterates over all armed `(fd, event, generation, handle)` entries in ascending `fd` order.
    pub fn active_watches(&self) -> impl Iterator<Item = (i32, EpollEventDesc, u64, &T)> {
        self.iter_with_state()
            .filter(|(_, _, _, st)| !st.disarmed)
            .map(|(fd, ev, h, st)| (fd, ev, st.epoch, h))
    }

    fn iter_with_state(&self) -> impl Iterator<Item = (i32, EpollEventDesc, &T, WatchState)> {
        let neg = self
            .overflow
            .range(..0)
            .map(|(&fd, (ev, h, st))| (fd, *ev, h, *st));
        let dense = DenseIter {
            dense: &self.dense,
            used: &self.dense_used,
            word_idx: 0,
            cur_word: self.dense_used.first().copied().unwrap_or(0),
        };
        let pos = self
            .overflow
            .range(DENSE_FD_LIMIT..)
            .map(|(&fd, (ev, h, st))| (fd, *ev, h, *st));
        neg.chain(dense).chain(pos)
    }
}

struct DenseIter<'a, T> {
    dense: &'a [Option<(EpollEventDesc, T, WatchState)>],
    used: &'a [u64],
    word_idx: usize,
    cur_word: u64,
}

impl<'a, T> Iterator for DenseIter<'a, T> {
    type Item = (i32, EpollEventDesc, &'a T, WatchState);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.cur_word != 0 {
                let bit = self.cur_word.trailing_zeros() as usize;
                self.cur_word &= self.cur_word - 1;
                let idx = self.word_idx * 64 + bit;
                if let Some(Some((ev, h, st))) = self.dense.get(idx) {
                    return Some((idx as i32, *ev, h, *st));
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
    fn epollet_rearms_on_edge_gen_advance() {
        let mut tbl = EpollTable::new();
        let ev = EpollEventDesc {
            events: EPOLLIN | EPOLLOUT | EPOLLET,
            data: 7,
        };
        tbl.add(3, ev, ()).unwrap();
        let wgen = tbl.active_watches().next().unwrap().2;
        assert_eq!(
            tbl.record_poll_outcome_with_gens(3, wgen, EPOLLIN | EPOLLOUT, 0, Some(1), Some(10)),
            EPOLLIN | EPOLLOUT
        );
        // Unchanged generations keep both edge-triggered flags suppressed.
        assert_eq!(
            tbl.record_poll_outcome_with_gens(3, wgen, EPOLLIN | EPOLLOUT, 0, Some(1), Some(10)),
            0
        );
        // Advancing only in_gen re-triggers delivery (eval_watch_delivery returns all ready bits).
        assert_eq!(
            tbl.record_poll_outcome_with_gens(3, wgen, EPOLLIN | EPOLLOUT, 0, Some(2), Some(10)),
            EPOLLIN | EPOLLOUT
        );
        // Advancing only out_gen re-triggers delivery (eval_watch_delivery returns all ready bits).
        assert_eq!(
            tbl.record_poll_outcome_with_gens(3, wgen, EPOLLIN | EPOLLOUT, 0, Some(2), Some(11)),
            EPOLLIN | EPOLLOUT
        );
        // Pending EPOLLIN clears its latch and saved generation.
        assert_eq!(
            tbl.record_poll_outcome_with_gens(3, wgen, EPOLLOUT, EPOLLIN, Some(2), Some(11)),
            0
        );
        assert_eq!(
            tbl.record_poll_outcome_with_gens(3, wgen, EPOLLIN, EPOLLOUT, Some(2), Some(11)),
            EPOLLIN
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

    #[test]
    fn add_or_replace_if_and_remove_if_cover_dense_and_overflow() {
        let mut tbl = EpollTable::new();
        let ev1 = EpollEventDesc {
            events: 1,
            data: 10,
        };
        let ev2 = EpollEventDesc {
            events: 4,
            data: 20,
        };

        for fd in [7, DENSE_FD_LIMIT, -3] {
            assert_eq!(
                tbl.add_or_replace_if(fd, ev1, 100u32, |a, b| a == b),
                Ok(None)
            );
            assert_eq!(
                tbl.add_or_replace_if(fd, ev2, 100u32, |a, b| a == b),
                Err(EpollError::AlreadyExists)
            );
            let len_before = tbl.len();
            let g_before = tbl.active_watches().find(|(wfd, ..)| *wfd == fd).unwrap().2;
            assert_eq!(
                tbl.add_or_replace_if(fd, ev2, 200u32, |a, b| a == b),
                Ok(Some(100u32))
            );
            assert_eq!(tbl.len(), len_before);
            let g_after = tbl.active_watches().find(|(wfd, ..)| *wfd == fd).unwrap().2;
            assert_ne!(g_before, g_after);
            assert_eq!(tbl.remove_if(fd, |h| *h == 100), None);
            assert!(tbl.contains(fd));
            assert_eq!(tbl.remove_if(fd, |h| *h == 200), Some((ev2, 200)));
            assert!(!tbl.contains(fd));
            assert_eq!(tbl.remove_if(fd, |_| true), None);
        }
        assert!(tbl.is_empty());
    }

    #[test]
    fn nest_budget_deduplicates_and_caps() {
        let mut b = EpollNestBudget::new(4);
        assert!(b.enter_table(10, 0));
        // Duplicate table identity is rejected.
        assert!(!b.enter_table(10, 1));
        // Depth >= MAX_EPOLL_NEST_DEPTH is rejected.
        assert!(!b.enter_table(11, MAX_EPOLL_NEST_DEPTH));
        assert!(b.enter_table(11, MAX_EPOLL_NEST_DEPTH - 1));
        assert!(b.take_leaf(100));
        assert!(!b.take_leaf(100));
        assert!(b.take_leaf(101));
        // Budget exhausted after 4 entries (2 tables + 2 leaves).
        assert!(!b.enter_table(12, 1));
        assert!(!b.take_leaf(102));
    }

    #[test]
    fn edge_triggered_and_oneshot_delivery_semantics() {
        let mut tbl = EpollTable::new();
        let ev_et = EpollEventDesc {
            events: EPOLLET | 0x1,
            data: 11,
        };
        tbl.add(13, ev_et, 1u32).unwrap();
        let g1 = tbl.active_watches().next().unwrap().2;
        assert_eq!(tbl.record_poll_outcome(13, g1, 0x1), 0x1);
        assert_eq!(tbl.record_poll_outcome(13, g1, 0x1), 0);
        assert_eq!(tbl.record_poll_outcome(13, g1, 0x4), 0);
        // Multi-flag EPOLLET: latched POLLOUT must not prevent POLLIN from firing.
        let ev_rw = EpollEventDesc {
            events: EPOLLET | 0x1 | 0x4,
            data: 12,
        };
        tbl.add(99, ev_rw, 2u32).unwrap();
        let g2 = tbl.active_watches().find(|(fd, ..)| *fd == 99).unwrap().2;
        assert_eq!(tbl.record_poll_outcome_masked(99, g2, 0x4, 0x1), 0x4);
        assert_eq!(tbl.record_poll_outcome_masked(99, g2, 0x4, 0x1), 0);
        assert_eq!(tbl.record_poll_outcome_masked(99, g2, 0x1, 0), 0x1);
        assert_eq!(clear_edge_bits(0x5, 0x1), 0x4);
        assert_eq!(tbl.record_poll_outcome_masked(99, g2, 0, 0x5), 0);
        assert_eq!(tbl.record_poll_outcome_masked(99, g2, 0x4, 0x1), 0x4);
        assert_eq!(
            tbl.record_poll_outcome(13, g1, 0x1 | EPOLLHUP),
            0x1 | EPOLLHUP
        );
        assert_eq!(tbl.record_poll_outcome(13, g1, 0x1 | EPOLLHUP), 0);
        assert_eq!(tbl.record_poll_outcome(13, g1, 0), 0);
        assert_eq!(tbl.record_poll_outcome(13, g1, 0x1), 0x1);
        assert_eq!(tbl.record_poll_outcome(13, g1, 0x1), 0);
        assert_eq!(tbl.modify_replace(13, ev_et, 2u32).unwrap(), 1u32);
        let g2 = tbl.active_watches().next().unwrap().2;
        assert_ne!(g1, g2);
        assert_eq!(tbl.record_poll_outcome(13, g1, 0x1), 0);
        assert_eq!(tbl.record_poll_outcome(13, g2, 0x1), 0x1);

        let ev_os = EpollEventDesc {
            events: EPOLLONESHOT | 0x1,
            data: 22,
        };
        tbl.add(14, ev_os, 3u32).unwrap();
        let go1 = tbl.active_watches().find(|(fd, ..)| *fd == 14).unwrap().2;
        assert_eq!(tbl.record_poll_outcome(14, go1, 0x1), 0x1);
        assert!(tbl.active_watches().all(|(fd, ..)| fd != 14));
        assert_eq!(tbl.record_poll_outcome(14, go1, 0x1), 0);
        tbl.modify_replace(14, ev_os, 4u32).unwrap();
        let go2 = tbl.active_watches().find(|(fd, ..)| *fd == 14).unwrap().2;
        assert_eq!(tbl.record_poll_outcome(14, go2, 0x1), 0x1);
    }

    #[test]
    fn change_gen_tracks_mutations_only() {
        let mut tbl = EpollTable::new();
        assert_eq!(tbl.change_gen(), 0);
        let ev = EpollEventDesc {
            events: EPOLLIN,
            data: 1,
        };
        assert_eq!(tbl.remove(5), Err(EpollError::NotFound));
        assert_eq!(tbl.modify(5, ev, 10u32), Err(EpollError::NotFound));
        assert_eq!(tbl.change_gen(), 0);

        tbl.add(5, ev, 10u32).unwrap();
        let g1 = tbl.change_gen();
        assert!(g1 > 0);
        assert_eq!(tbl.add(5, ev, 11u32), Err(EpollError::AlreadyExists));
        assert_eq!(tbl.change_gen(), g1);

        tbl.modify(
            5,
            EpollEventDesc {
                events: EPOLLOUT,
                data: 2,
            },
            12u32,
        )
        .unwrap();
        let g2 = tbl.change_gen();
        assert!(g2 > g1);

        assert_eq!(tbl.remove_if(5, |h| *h == 99), None);
        assert_eq!(tbl.change_gen(), g2);
        assert!(tbl.remove_if(5, |h| *h == 12).is_some());
        let g3 = tbl.change_gen();
        assert!(g3 > g2);

        assert_eq!(
            tbl.add_or_replace_if(DENSE_FD_LIMIT, ev, 1u32, |a, b| a == b),
            Ok(None)
        );
        let g4 = tbl.change_gen();
        assert!(g4 > g3);
        assert_eq!(
            tbl.add_or_replace_if(DENSE_FD_LIMIT, ev, 2u32, |a, b| a == b),
            Ok(Some(1u32))
        );
        let g5 = tbl.change_gen();
        assert!(g5 > g4);
        assert_eq!(tbl.modify_replace(DENSE_FD_LIMIT, ev, 3u32), Ok(2u32));
        let g6 = tbl.change_gen();
        assert!(g6 > g5);
        tbl.remove(DENSE_FD_LIMIT).unwrap();
        assert!(tbl.change_gen() > g6);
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

    #[kani::proof]
    fn kani_epoll_eval_watch_delivery_soundness() {
        let reg_events: u32 = kani::any();
        let ready_bits: u32 = kani::any();
        let edge_latched: u32 = kani::any();
        let disarmed: bool = kani::any();
        let (deliver, next_latched, next_disarmed) =
            eval_watch_delivery(reg_events, ready_bits, edge_latched, disarmed);
        assert_eq!(
            deliver & !(ready_bits & (reg_events | EPOLL_ALWAYS_MASK)),
            0
        );
        if disarmed {
            assert_eq!(deliver, 0);
            assert!(next_disarmed);
        } else if ready_bits == 0 {
            assert_eq!(deliver, 0);
            assert_eq!(next_latched, 0);
            assert!(!next_disarmed);
        } else if (reg_events & EPOLLET) != 0 && deliver != 0 {
            let (d2, l2, _) =
                eval_watch_delivery(reg_events, ready_bits, next_latched, next_disarmed);
            assert_eq!(d2, 0);
            assert_eq!(l2, next_latched);
        }
        if !disarmed && (reg_events & EPOLLONESHOT) != 0 && deliver != 0 {
            assert!(next_disarmed);
        }
    }

    #[kani::proof]
    fn kani_epoll_nest_budget_enforces_depth_and_cap() {
        let depth: usize = kani::any();
        let remaining: usize = kani::any();
        let already_visited: bool = kani::any();
        let ok = can_enter_nest_table(depth, remaining, already_visited);
        assert_eq!(
            ok,
            depth < MAX_EPOLL_NEST_DEPTH && remaining > 0 && !already_visited
        );
        if depth >= MAX_EPOLL_NEST_DEPTH || remaining == 0 || already_visited {
            assert!(!ok);
        }
    }

    #[kani::proof]
    fn kani_epoll_classify_add_soundness() {
        let occupied: bool = kani::any();
        let same_file: bool = kani::any();
        let action = classify_epoll_add(occupied, same_file);
        if !occupied {
            assert_eq!(action, EpollAddAction::Insert);
        } else if same_file {
            assert_eq!(action, EpollAddAction::RejectExists);
        } else {
            assert_eq!(action, EpollAddAction::ReplaceStale);
        }
    }

    #[kani::proof]
    fn kani_epoll_pri_delivery_matches_contract() {
        let edge_triggered: bool = kani::any();
        let reg = EPOLLPRI | EPOLLERR | if edge_triggered { EPOLLET } else { 0 };
        let (deliver, latched, disarmed) = eval_watch_delivery(reg, EPOLLPRI, 0, false);
        assert_eq!(deliver, EPOLLPRI);
        assert!(!disarmed);
        if edge_triggered {
            assert_eq!(latched, EPOLLPRI);
            let (d2, l2, _) = eval_watch_delivery(reg, EPOLLPRI, latched, false);
            assert_eq!(d2, 0);
            assert_eq!(l2, EPOLLPRI);
            let (d3, l3, _) = eval_watch_delivery(reg, 0, l2, false);
            assert_eq!(d3, 0);
            assert_eq!(l3, 0);
        } else {
            assert_eq!(latched, 0);
        }
    }
}
