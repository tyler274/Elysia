//! One open `/dev/ntsync` instance: its objects, queued waiters, and the
//! wake rules that hand objects to waiters.
//!
//! Like Linux, a state change hands the object straight to a queued waiter
//! (first wait-all waiters on that object, then wait-any waiters in FIFO
//! order) and records the satisfied index in the waiter's outcome. A waiter
//! never re-races for an object after it is woken, so a release can never be
//! lost between a waiter's check and its sleep: the caller keeps the whole
//! device behind one lock and evaluates [`NtsyncDevice::outcome`] under it.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::NtsyncError;
use crate::object::{Acquired, ObjState, acquire_all};
use crate::uapi::{NTSYNC_MAX_WAIT_COUNT, NtsyncEventArgs, NtsyncMutexArgs, NtsyncSemArgs};

/// Caller-chosen identifier of an object (the elysia driver uses the object
/// file's id).
pub type ObjId = u64;

/// Identifier of a queued wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WaitId(u64);

/// How a wait was satisfied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitOutcome {
    /// Satisfied object index; `count` for the alert event, 0 for wait-all.
    pub index: u32,
    /// An acquired mutex had been abandoned (`EOWNERDEAD`).
    pub ownerdead: bool,
}

/// The result of a state change: the ioctl's value and whether any waiter
/// was satisfied and needs waking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Changed<T> {
    /// Value reported to the caller of the ioctl.
    pub value: T,
    /// At least one queued waiter now has an outcome.
    pub woke: bool,
}

#[derive(Clone, Debug)]
struct ObjEntry {
    state: ObjState,
    /// The object's file plus every queued wait naming it.
    refs: usize,
    /// `(wait, index)` in queue order.
    any_waiters: Vec<(WaitId, u32)>,
    all_waiters: Vec<WaitId>,
}

#[derive(Clone, Debug)]
struct Waiter {
    owner: u32,
    all: bool,
    objs: Vec<ObjId>,
    alert: Option<ObjId>,
    outcome: Option<WaitOutcome>,
}

/// All objects and waiters of one `/dev/ntsync` file.
#[derive(Clone, Debug, Default)]
pub struct NtsyncDevice {
    objs: BTreeMap<ObjId, ObjEntry>,
    waiters: BTreeMap<WaitId, Waiter>,
    next_wait: u64,
}

impl NtsyncDevice {
    /// Creates an empty device.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a newly created object under `id`.
    pub fn insert(&mut self, id: ObjId, state: ObjState) -> Result<(), NtsyncError> {
        if self.objs.contains_key(&id) {
            return Err(NtsyncError::InvalidArgument);
        }
        self.objs.insert(
            id,
            ObjEntry {
                state,
                refs: 1,
                any_waiters: Vec::new(),
                all_waiters: Vec::new(),
            },
        );
        Ok(())
    }

    /// Drops the file reference of object `id`; the object stays alive while
    /// a queued wait still names it.
    pub fn close(&mut self, id: ObjId) {
        self.put(id);
    }

    /// Whether object `id` is still alive.
    pub fn contains(&self, id: ObjId) -> bool {
        self.objs.contains_key(&id)
    }

    /// The current state of object `id`.
    pub fn state(&self, id: ObjId) -> Option<ObjState> {
        self.objs.get(&id).map(|e| e.state)
    }

    fn put(&mut self, id: ObjId) {
        if let Some(entry) = self.objs.get_mut(&id) {
            entry.refs -= 1;
            if entry.refs == 0 {
                self.objs.remove(&id);
            }
        }
    }

    fn entry_mut(&mut self, id: ObjId) -> Result<&mut ObjEntry, NtsyncError> {
        self.objs.get_mut(&id).ok_or(NtsyncError::InvalidArgument)
    }

    fn entry(&self, id: ObjId) -> Result<&ObjEntry, NtsyncError> {
        self.objs.get(&id).ok_or(NtsyncError::InvalidArgument)
    }

    /// `NTSYNC_IOC_SEM_RELEASE`.
    pub fn sem_release(&mut self, id: ObjId, add: u32) -> Result<Changed<u32>, NtsyncError> {
        let prev = self.entry_mut(id)?.state.sem_release(add)?;
        Ok(Changed {
            value: prev,
            woke: self.wake_obj(id),
        })
    }

    /// `NTSYNC_IOC_MUTEX_UNLOCK`; the value is the previous count.
    pub fn mutex_unlock(&mut self, id: ObjId, owner: u32) -> Result<Changed<u32>, NtsyncError> {
        let prev = self.entry_mut(id)?.state.mutex_unlock(owner)?;
        Ok(Changed {
            value: prev,
            woke: self.wake_obj(id),
        })
    }

    /// `NTSYNC_IOC_MUTEX_KILL`.
    pub fn mutex_kill(&mut self, id: ObjId, owner: u32) -> Result<Changed<()>, NtsyncError> {
        self.entry_mut(id)?.state.mutex_kill(owner)?;
        Ok(Changed {
            value: (),
            woke: self.wake_obj(id),
        })
    }

    /// `NTSYNC_IOC_EVENT_SET`; the value is the previous signaled state.
    pub fn event_set(&mut self, id: ObjId) -> Result<Changed<bool>, NtsyncError> {
        let prev = self.entry_mut(id)?.state.event_store(true)?;
        Ok(Changed {
            value: prev,
            woke: self.wake_obj(id),
        })
    }

    /// `NTSYNC_IOC_EVENT_PULSE`: signals, wakes every waiter that can take
    /// the event now, then resets it.
    pub fn event_pulse(&mut self, id: ObjId) -> Result<Changed<bool>, NtsyncError> {
        let prev = self.entry_mut(id)?.state.event_store(true)?;
        let woke = self.wake_obj(id);
        self.entry_mut(id)?.state.event_store(false)?;
        Ok(Changed { value: prev, woke })
    }

    /// `NTSYNC_IOC_EVENT_RESET`; never wakes anyone.
    pub fn event_reset(&mut self, id: ObjId) -> Result<bool, NtsyncError> {
        self.entry_mut(id)?.state.event_store(false)
    }

    /// `NTSYNC_IOC_SEM_READ`.
    pub fn sem_read(&self, id: ObjId) -> Result<NtsyncSemArgs, NtsyncError> {
        self.entry(id)?.state.sem_read()
    }

    /// `NTSYNC_IOC_MUTEX_READ`: the state and whether it is abandoned.
    pub fn mutex_read(&self, id: ObjId) -> Result<(NtsyncMutexArgs, bool), NtsyncError> {
        self.entry(id)?.state.mutex_read()
    }

    /// `NTSYNC_IOC_EVENT_READ`.
    pub fn event_read(&self, id: ObjId) -> Result<NtsyncEventArgs, NtsyncError> {
        self.entry(id)?.state.event_read()
    }

    /// Returns a strictly ascending, deduplicated object-ID lock order for a
    /// batch wait (including optional alert object), guaranteeing deadlock-free
    /// multi-object acquisition across concurrent callers.
    pub fn canonical_lock_order(objs: &[ObjId], alert: Option<ObjId>) -> Vec<ObjId> {
        let mut order: Vec<ObjId> = Vec::with_capacity(objs.len() + usize::from(alert.is_some()));
        order.extend_from_slice(objs);
        if let Some(id) = alert {
            order.push(id);
        }
        order.sort_unstable();
        order.dedup();
        order
    }

    /// Validates that a wait-all batch names at most [`NTSYNC_MAX_WAIT_COUNT`]
    /// distinct object IDs (alert included), failing closed with `InvalidArgument`.
    pub fn validate_unique_wait_objs(
        objs: &[ObjId],
        alert: Option<ObjId>,
    ) -> Result<(), NtsyncError> {
        if objs.len() > NTSYNC_MAX_WAIT_COUNT {
            return Err(NtsyncError::InvalidArgument);
        }
        for (i, id) in objs.iter().chain(alert.iter()).enumerate() {
            if objs[..i.min(objs.len())].contains(id) {
                return Err(NtsyncError::InvalidArgument);
            }
        }
        Ok(())
    }

    /// Queues a `WAIT_ANY` (`all == false`) or `WAIT_ALL` and tries to
    /// satisfy it at once. Every id must name a live object of this device,
    /// and a wait-all must name distinct objects (alert included); otherwise
    /// `EINVAL`, like Linux.
    pub fn begin_wait(
        &mut self,
        owner: u32,
        objs: &[ObjId],
        alert: Option<ObjId>,
        all: bool,
    ) -> Result<WaitId, NtsyncError> {
        if owner == 0 || objs.len() > NTSYNC_MAX_WAIT_COUNT {
            return Err(NtsyncError::InvalidArgument);
        }
        if all {
            Self::validate_unique_wait_objs(objs, alert)?;
        }
        for id in objs.iter().chain(alert.iter()) {
            if !self.objs.contains_key(id) {
                return Err(NtsyncError::InvalidArgument);
            }
        }

        let wid = WaitId(self.next_wait);
        self.next_wait += 1;
        let count = objs.len() as u32;
        for (i, id) in objs.iter().enumerate() {
            let entry = self.objs.get_mut(id).expect("validated above");
            entry.refs += 1;
            if all {
                entry.all_waiters.push(wid);
            } else {
                entry.any_waiters.push((wid, i as u32));
            }
        }
        if let Some(id) = alert {
            let entry = self.objs.get_mut(&id).expect("validated above");
            entry.refs += 1;
            entry.any_waiters.push((wid, count));
        }
        self.waiters.insert(
            wid,
            Waiter {
                owner,
                all,
                objs: objs.to_vec(),
                alert,
                outcome: None,
            },
        );

        // The API checks the objects before the alert event.
        if all {
            self.try_wake_all(wid);
        } else {
            for &id in objs {
                if self.outcome(wid).is_some() {
                    break;
                }
                self.try_wake_any(id);
            }
        }
        if let Some(id) = alert
            && self.outcome(wid).is_none()
        {
            self.try_wake_any(id);
        }
        Ok(wid)
    }

    /// The outcome of a queued wait, once satisfied.
    pub fn outcome(&self, wid: WaitId) -> Option<WaitOutcome> {
        self.waiters.get(&wid).and_then(|w| w.outcome)
    }

    /// Dequeues a wait and returns its outcome. A satisfied wait reports
    /// success even if the caller gave up (timeout or signal) afterwards,
    /// because the objects were already handed to it.
    pub fn end_wait(&mut self, wid: WaitId) -> Option<WaitOutcome> {
        let waiter = self.waiters.remove(&wid)?;
        for &id in waiter.objs.iter().chain(waiter.alert.iter()) {
            if let Some(entry) = self.objs.get_mut(&id) {
                entry.any_waiters.retain(|&(w, _)| w != wid);
                entry.all_waiters.retain(|&w| w != wid);
            }
            self.put(id);
        }
        waiter.outcome
    }

    /// Number of queued waits.
    pub fn waiter_count(&self) -> usize {
        self.waiters.len()
    }

    /// Reference count for live object `id` (1 for the object's fd plus one
    /// per queued wait reference, including alert slots), or `None` if freed.
    pub fn obj_refcount(&self, id: ObjId) -> Option<usize> {
        self.objs.get(&id).map(|e| e.refs)
    }

    /// Whether wait `wid` is currently queued in this device.
    pub fn is_waiter_queued(&self, wid: WaitId) -> bool {
        self.waiters.contains_key(&wid)
    }

    /// Hands object `id` to its queued waiters after a state change.
    fn wake_obj(&mut self, id: ObjId) -> bool {
        let mut woke = false;
        let all_waiters = self
            .objs
            .get(&id)
            .map(|e| e.all_waiters.clone())
            .unwrap_or_default();
        for wid in all_waiters {
            woke |= self.try_wake_all(wid);
        }
        woke | self.try_wake_any(id)
    }

    /// Grants every object of wait-all `wid` at once, or none of them.
    fn try_wake_all(&mut self, wid: WaitId) -> bool {
        let Some(waiter) = self.waiters.get(&wid) else {
            return false;
        };
        if waiter.outcome.is_some() || !waiter.all {
            return false;
        }
        let owner = waiter.owner;
        let ids = waiter.objs.clone();
        let mut states: Vec<ObjState> = ids.iter().map(|id| self.objs[id].state).collect();
        let Some(acq) = acquire_all(&mut states, owner) else {
            return false;
        };
        for (id, state) in ids.iter().zip(states) {
            self.objs.get_mut(id).expect("queued object is alive").state = state;
        }
        self.waiters.get_mut(&wid).expect("checked above").outcome = Some(WaitOutcome {
            index: 0,
            ownerdead: acq.ownerdead,
        });
        true
    }

    /// Grants object `id` to its wait-any waiters in queue order while it
    /// stays signaled for them.
    fn try_wake_any(&mut self, id: ObjId) -> bool {
        let Some(entry) = self.objs.get(&id) else {
            return false;
        };
        let queue = entry.any_waiters.clone();
        let mut woke = false;
        for (wid, index) in queue {
            let Some(waiter) = self.waiters.get(&wid) else {
                continue;
            };
            if waiter.outcome.is_some() {
                continue;
            }
            let owner = waiter.owner;
            let state = &mut self.objs.get_mut(&id).expect("checked above").state;
            if let Some(Acquired { ownerdead }) = state.try_acquire(owner) {
                self.waiters.get_mut(&wid).expect("checked above").outcome =
                    Some(WaitOutcome { index, ownerdead });
                woke = true;
            }
        }
        woke
    }
}

#[cfg(test)]
mod batch_order_tests {
    use super::*;

    #[test]
    fn canonical_lock_order_is_strictly_sorted_and_deduped() {
        let a = NtsyncDevice::canonical_lock_order(&[9, 3, 7, 3], Some(5));
        let b = NtsyncDevice::canonical_lock_order(&[7, 5, 9, 3], Some(3));
        assert_eq!(a, b);
        assert_eq!(a, alloc::vec![3, 5, 7, 9]);
        assert!(NtsyncDevice::validate_unique_wait_objs(&[3, 5, 7], Some(9)).is_ok());
        assert_eq!(
            NtsyncDevice::validate_unique_wait_objs(&[3, 5, 7], Some(5)),
            Err(NtsyncError::InvalidArgument)
        );
    }

    #[test]
    fn wait_any_fifo_fairness_serves_earliest_waiter_first() {
        let mut dev = NtsyncDevice::new();
        dev.insert(
            1,
            ObjState::new_sem(NtsyncSemArgs { count: 0, max: 4 }).unwrap(),
        )
        .unwrap();
        let w1 = dev.begin_wait(1, &[1], None, false).unwrap();
        let w2 = dev.begin_wait(2, &[1], None, false).unwrap();
        let w3 = dev.begin_wait(3, &[1], None, false).unwrap();
        assert_eq!(dev.outcome(w1), None);
        assert_eq!(dev.outcome(w2), None);
        assert_eq!(dev.outcome(w3), None);

        assert!(dev.sem_release(1, 1).unwrap().woke);
        assert!(dev.outcome(w1).is_some());
        assert!(dev.outcome(w2).is_none());
        assert!(dev.outcome(w3).is_none());

        assert!(dev.sem_release(1, 1).unwrap().woke);
        assert!(dev.outcome(w2).is_some());
        assert!(dev.outcome(w3).is_none());

        assert!(dev.sem_release(1, 1).unwrap().woke);
        assert!(dev.outcome(w3).is_some());
    }
}
