//! Pure-safe System V semaphore set table with atomic `semop`/`semtimedop`
//! rollback, `SEM_UNDO` accounting, and full `semctl` semantics.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::IpcError;
use crate::uapi::{
    IPC_CREAT, IPC_EXCL, IPC_PRIVATE, IpcCred, IpcPerm, MAX_SEM_OPS, MAX_SEM_SETS,
    MAX_SEM_UNDO_ENTRIES, MAX_SEMS_PER_SET, SEM_UNDO, SEMVMX, Sembuf,
};

/// One semaphore entry inside a [`SemSet`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SemEntry {
    /// Current semaphore value (`0..=SEMVMX`).
    pub val: i32,
    /// PID of the last process that modified this semaphore.
    pub pid: u32,
    /// Count of waiters blocked on `sem_op < 0`.
    pub ncnt: u32,
    /// Count of waiters blocked on `sem_op == 0`.
    pub zcnt: u32,
}

/// Snapshot metadata for one semaphore set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemSet {
    /// Public semaphore set identifier (`semid`).
    pub id: i32,
    /// Ownership and permission record.
    pub perm: IpcPerm,
    /// Last `semop` timestamp (seconds).
    pub otime: u64,
    /// Last change timestamp (seconds).
    pub ctime: u64,
    /// Semaphore entries (`1..=MAX_SEMS_PER_SET`).
    pub sems: Vec<SemEntry>,
}

/// Bounded System V semaphore set table.
#[derive(Clone, Debug, Default)]
pub struct SemTable {
    sets: BTreeMap<i32, SemSet>,
    undo: BTreeMap<(u32, i32, u16), i32>,
    next_seq: u16,
    next_slot: i32,
}

impl SemTable {
    /// Construct an empty semaphore set table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sets: BTreeMap::new(),
            undo: BTreeMap::new(),
            next_seq: 0,
            next_slot: 0,
        }
    }

    /// Number of active semaphore sets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sets.len()
    }

    /// Return `true` if no semaphore sets exist.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    /// Total number of tracked `SEM_UNDO` entries.
    #[must_use]
    pub fn undo_count(&self) -> usize {
        self.undo.len()
    }

    /// Create or look up a semaphore set (`semget`).
    pub fn semget(
        &mut self,
        key: i32,
        nsems: i32,
        semflg: i32,
        cred: IpcCred,
        now_sec: u64,
    ) -> Result<i32, IpcError> {
        if nsems < 0 || (nsems as usize) > MAX_SEMS_PER_SET {
            return Err(IpcError::InvalidArgument);
        }
        let create = (semflg & IPC_CREAT) != 0;
        let excl = (semflg & IPC_EXCL) != 0;

        if key != IPC_PRIVATE
            && let Some(existing) = self.sets.values().find(|s| s.perm.key == key)
        {
            if create && excl {
                return Err(IpcError::AlreadyExists);
            }
            if !existing.perm.check_access(cred, true, false) {
                return Err(IpcError::PermissionDenied);
            }
            if nsems as usize > existing.sems.len() {
                return Err(IpcError::InvalidArgument);
            }
            return Ok(existing.id);
        }

        if key != IPC_PRIVATE && !create {
            return Err(IpcError::NotFound);
        }
        if nsems == 0 {
            return Err(IpcError::InvalidArgument);
        }
        if self.sets.len() >= MAX_SEM_SETS {
            return Err(IpcError::NoSpace);
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let id = self.alloc_id();
        let mode = (semflg & 0o777) as u16;
        let set = SemSet {
            id,
            perm: IpcPerm::new(key, cred, mode, seq),
            otime: 0,
            ctime: now_sec,
            sems: vec![SemEntry::default(); nsems as usize],
        };
        self.sets.insert(id, set);
        Ok(id)
    }

    fn alloc_id(&mut self) -> i32 {
        let mut candidate = if self.next_slot <= 0 {
            1
        } else {
            self.next_slot
        };
        while self.sets.contains_key(&candidate) {
            candidate = if candidate >= i32::MAX - 1 {
                1
            } else {
                candidate + 1
            };
        }
        self.next_slot = if candidate >= i32::MAX - 1 {
            1
        } else {
            candidate + 1
        };
        candidate
    }

    /// Execute an atomic batch of `sembuf` operations with rollback on failure
    /// and per-process `SEM_UNDO` recording.
    pub fn semop(
        &mut self,
        semid: i32,
        ops: &[Sembuf],
        cred: IpcCred,
        now_sec: u64,
    ) -> Result<(), IpcError> {
        if ops.is_empty() || ops.len() > MAX_SEM_OPS {
            return Err(IpcError::InvalidArgument);
        }
        let set = self.sets.get(&semid).ok_or(IpcError::InvalidArgument)?;
        let need_write = ops.iter().any(|op| op.sem_op != 0);
        if !set.perm.check_access(cred, !need_write, need_write) {
            return Err(IpcError::PermissionDenied);
        }

        // Apply on a temporary snapshot so failure leaves the set untouched.
        let mut next_sems = set.sems.clone();
        let mut undo_deltas: Vec<(u16, i32)> = Vec::new();
        for op in ops {
            let idx = usize::from(op.sem_num);
            if idx >= next_sems.len() {
                return Err(IpcError::InvalidArgument);
            }
            let delta = i32::from(op.sem_op);
            let cur = next_sems[idx].val;
            if delta == 0 {
                if cur != 0 {
                    return Err(IpcError::WouldBlock);
                }
            } else if delta < 0 {
                let need = cur.checked_add(delta).ok_or(IpcError::RangeError)?;
                if need < 0 {
                    return Err(IpcError::WouldBlock);
                }
                next_sems[idx].val = need;
                next_sems[idx].pid = cred.pid;
            } else {
                let updated = cur.checked_add(delta).ok_or(IpcError::RangeError)?;
                if updated > SEMVMX {
                    return Err(IpcError::RangeError);
                }
                next_sems[idx].val = updated;
                next_sems[idx].pid = cred.pid;
            }
            if (op.sem_flg & SEM_UNDO) != 0 && delta != 0 {
                undo_deltas.push((op.sem_num, delta));
            }
        }

        // Verify SEM_UNDO capacity and arithmetic using a staged map so multiple
        // SEM_UNDO operations on the same semaphore accumulate accurately.
        let mut undo_updates: BTreeMap<(u32, i32, u16), i32> = BTreeMap::new();
        let mut new_entries = 0usize;
        for (sem_num, delta) in undo_deltas {
            let key = (cred.pid, semid, sem_num);
            let prior = match undo_updates.get(&key).copied() {
                Some(staged) => staged,
                None => match self.undo.get(&key).copied() {
                    Some(existing) => existing,
                    None => {
                        new_entries = new_entries.saturating_add(1);
                        0
                    }
                },
            };
            let adj = prior.checked_sub(delta).ok_or(IpcError::RangeError)?;
            if !(-SEMVMX..=SEMVMX).contains(&adj) {
                return Err(IpcError::RangeError);
            }
            undo_updates.insert(key, adj);
        }
        if self.undo.len().saturating_add(new_entries) > MAX_SEM_UNDO_ENTRIES {
            return Err(IpcError::NoSpace);
        }

        for (key, adj) in undo_updates {
            if adj == 0 {
                self.undo.remove(&key);
            } else {
                self.undo.insert(key, adj);
            }
        }
        let target = self.sets.get_mut(&semid).ok_or(IpcError::InvalidArgument)?;
        target.sems = next_sems;
        target.otime = now_sec;
        Ok(())
    }

    /// Apply and clear all `SEM_UNDO` adjustments owned by `pid` (on exit).
    pub fn apply_exit_undo(&mut self, pid: u32) {
        let keys: Vec<(u32, i32, u16)> = self
            .undo
            .keys()
            .copied()
            .filter(|&(p, _, _)| p == pid)
            .collect();
        for key in keys {
            if let Some(adj) = self.undo.remove(&key)
                && let Some(set) = self.sets.get_mut(&key.1)
                && let Some(entry) = set.sems.get_mut(usize::from(key.2))
            {
                entry.val = entry.val.saturating_add(adj).clamp(0, SEMVMX);
            }
        }
    }

    /// Return a cloned snapshot for `IPC_STAT`.
    pub fn stat(&self, semid: i32, cred: IpcCred) -> Result<SemSet, IpcError> {
        let set = self.sets.get(&semid).ok_or(IpcError::InvalidArgument)?;
        if !set.perm.check_access(cred, true, false) {
            return Err(IpcError::PermissionDenied);
        }
        Ok(set.clone())
    }

    /// Return a cloned snapshot by table index for `SEM_STAT`.
    pub fn stat_by_index(&self, index: usize, cred: IpcCred) -> Result<SemSet, IpcError> {
        let set = self
            .sets
            .values()
            .nth(index)
            .ok_or(IpcError::InvalidArgument)?;
        if !set.perm.check_access(cred, true, false) {
            return Err(IpcError::PermissionDenied);
        }
        Ok(set.clone())
    }

    /// Update `uid`, `gid`, and `mode` (`IPC_SET`).
    pub fn set_perm(
        &mut self,
        semid: i32,
        uid: u32,
        gid: u32,
        mode: u16,
        cred: IpcCred,
        now_sec: u64,
    ) -> Result<(), IpcError> {
        let set = self.sets.get_mut(&semid).ok_or(IpcError::InvalidArgument)?;
        if !set.perm.can_admin(cred) {
            return Err(IpcError::NotPermitted);
        }
        set.perm.uid = uid;
        set.perm.gid = gid;
        set.perm.mode = mode & 0o777;
        set.ctime = now_sec;
        Ok(())
    }

    /// Remove a semaphore set immediately (`IPC_RMID`).
    pub fn remove(&mut self, semid: i32, cred: IpcCred) -> Result<(), IpcError> {
        let set = self.sets.get(&semid).ok_or(IpcError::InvalidArgument)?;
        if !set.perm.can_admin(cred) {
            return Err(IpcError::NotPermitted);
        }
        self.sets.remove(&semid);
        self.undo.retain(|&(_, id, _), _| id != semid);
        Ok(())
    }

    /// `GETVAL` for one semaphore.
    pub fn getval(&self, semid: i32, semnum: usize, cred: IpcCred) -> Result<i32, IpcError> {
        let set = self.sets.get(&semid).ok_or(IpcError::InvalidArgument)?;
        if !set.perm.check_access(cred, true, false) {
            return Err(IpcError::PermissionDenied);
        }
        set.sems
            .get(semnum)
            .map(|e| e.val)
            .ok_or(IpcError::InvalidArgument)
    }

    /// `SETVAL` for one semaphore (clears matching `SEM_UNDO` entries).
    pub fn setval(
        &mut self,
        semid: i32,
        semnum: usize,
        val: i32,
        cred: IpcCred,
        now_sec: u64,
    ) -> Result<(), IpcError> {
        if !(0..=SEMVMX).contains(&val) {
            return Err(IpcError::RangeError);
        }
        let set = self.sets.get_mut(&semid).ok_or(IpcError::InvalidArgument)?;
        if !set.perm.check_access(cred, false, true) {
            return Err(IpcError::PermissionDenied);
        }
        let entry = set.sems.get_mut(semnum).ok_or(IpcError::InvalidArgument)?;
        entry.val = val;
        entry.pid = cred.pid;
        set.ctime = now_sec;
        self.undo
            .retain(|&(_, id, num), _| !(id == semid && usize::from(num) == semnum));
        Ok(())
    }

    /// `GETALL` values for all semaphores in a set.
    pub fn getall(&self, semid: i32, cred: IpcCred) -> Result<Vec<u16>, IpcError> {
        let set = self.sets.get(&semid).ok_or(IpcError::InvalidArgument)?;
        if !set.perm.check_access(cred, true, false) {
            return Err(IpcError::PermissionDenied);
        }
        Ok(set.sems.iter().map(|e| e.val as u16).collect())
    }

    /// `SETALL` values atomically after validating all entries (`0..=SEMVMX`).
    pub fn setall(
        &mut self,
        semid: i32,
        vals: &[u16],
        cred: IpcCred,
        now_sec: u64,
    ) -> Result<(), IpcError> {
        let set = self.sets.get_mut(&semid).ok_or(IpcError::InvalidArgument)?;
        if !set.perm.check_access(cred, false, true) {
            return Err(IpcError::PermissionDenied);
        }
        if vals.len() != set.sems.len() {
            return Err(IpcError::InvalidArgument);
        }
        for &v in vals {
            if i32::from(v) > SEMVMX {
                return Err(IpcError::RangeError);
            }
        }
        for (entry, &v) in set.sems.iter_mut().zip(vals.iter()) {
            entry.val = i32::from(v);
            entry.pid = cred.pid;
        }
        set.ctime = now_sec;
        self.undo.retain(|&(_, id, _), _| id != semid);
        Ok(())
    }

    /// `GETPID` for one semaphore.
    pub fn getpid(&self, semid: i32, semnum: usize, cred: IpcCred) -> Result<u32, IpcError> {
        let set = self.sets.get(&semid).ok_or(IpcError::InvalidArgument)?;
        if !set.perm.check_access(cred, true, false) {
            return Err(IpcError::PermissionDenied);
        }
        set.sems
            .get(semnum)
            .map(|e| e.pid)
            .ok_or(IpcError::InvalidArgument)
    }

    /// `GETNCNT` for one semaphore.
    pub fn getncnt(&self, semid: i32, semnum: usize, cred: IpcCred) -> Result<u32, IpcError> {
        let set = self.sets.get(&semid).ok_or(IpcError::InvalidArgument)?;
        if !set.perm.check_access(cred, true, false) {
            return Err(IpcError::PermissionDenied);
        }
        set.sems
            .get(semnum)
            .map(|e| e.ncnt)
            .ok_or(IpcError::InvalidArgument)
    }

    /// `GETZCNT` for one semaphore.
    pub fn getzcnt(&self, semid: i32, semnum: usize, cred: IpcCred) -> Result<u32, IpcError> {
        let set = self.sets.get(&semid).ok_or(IpcError::InvalidArgument)?;
        if !set.perm.check_access(cred, true, false) {
            return Err(IpcError::PermissionDenied);
        }
        set.sems
            .get(semnum)
            .map(|e| e.zcnt)
            .ok_or(IpcError::InvalidArgument)
    }

    /// Total live semaphore count across all sets (for `SEM_INFO`).
    #[must_use]
    pub fn total_sems(&self) -> usize {
        self.sets.values().map(|s| s.sems.len()).sum()
    }
}
