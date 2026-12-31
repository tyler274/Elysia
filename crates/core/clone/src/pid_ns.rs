//! Pure-safe `#![no_std]` Linux PID namespace mapping table (`DAB-3469`, `M53.x`).
//!
//! Tracks the bijection between global `(tgid, tid)` identifiers and
//! namespace-local `(ns_pid, ns_tid)` identifiers without heap allocation,
//! `unsafe`, or atomics. The first task registered in a new namespace always
//! receives `(ns_pid = 1, ns_tid = 1)`.

/// Maximum concurrent live tasks tracked per non-initial PID namespace.
pub const MAX_PID_NS_ENTRIES: usize = 128;

/// Errors returned by [`PidNamespace`] registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PidNsError {
    /// Global `tgid` or `tid` was `0`.
    InvalidPid,
    /// Namespace task table reached [`MAX_PID_NS_ENTRIES`] (`EAGAIN`).
    Full,
    /// Namespace-local PID counter exhausted `u32::MAX`.
    Exhausted,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PidNsEntry {
    global_tgid: u32,
    global_tid: u32,
    ns_pid: u32,
    ns_tid: u32,
    occupied: bool,
}

/// Fixed-capacity PID namespace ID map with monotonic allocation starting at `1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PidNamespace {
    entries: [PidNsEntry; MAX_PID_NS_ENTRIES],
    len: usize,
    next_ns_pid: u32,
}

impl Default for PidNamespace {
    fn default() -> Self {
        Self::new()
    }
}

impl PidNamespace {
    /// Creates an empty PID namespace whose first assigned PID/TID is `1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [PidNsEntry {
                global_tgid: 0,
                global_tid: 0,
                ns_pid: 0,
                ns_tid: 0,
                occupied: false,
            }; MAX_PID_NS_ENTRIES],
            len: 0,
            next_ns_pid: 1,
        }
    }

    /// Returns the number of live task entries in this namespace.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no tasks are currently registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if another task can be registered without hitting [`PidNsError::Full`].
    #[must_use]
    pub const fn has_free_slot(&self) -> bool {
        self.len < MAX_PID_NS_ENTRIES
    }

    /// Registers `(global_tgid, global_tid)` inside this namespace and returns
    /// its namespace-local `(ns_pid, ns_tid)`.
    ///
    /// Threads sharing an already-registered `global_tgid` reuse that group's
    /// `ns_pid` and receive a fresh `ns_tid`. The first task registered in an
    /// empty namespace receives `(1, 1)`.
    pub fn register_task(
        &mut self,
        global_tgid: u32,
        global_tid: u32,
    ) -> Result<(u32, u32), PidNsError> {
        if global_tgid == 0 || global_tid == 0 {
            return Err(PidNsError::InvalidPid);
        }

        let mut free_idx: Option<usize> = None;
        let mut group_ns_pid: Option<u32> = None;
        let mut i = 0;
        while i < MAX_PID_NS_ENTRIES {
            let e = self.entries[i];
            if e.occupied {
                if e.global_tid == global_tid {
                    return Ok((e.ns_pid, e.ns_tid));
                }
                if e.global_tgid == global_tgid {
                    group_ns_pid = Some(e.ns_pid);
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
            i += 1;
        }

        let Some(slot) = free_idx else {
            return Err(PidNsError::Full);
        };
        let ns_tid = self.next_ns_pid;
        let next = self
            .next_ns_pid
            .checked_add(1)
            .ok_or(PidNsError::Exhausted)?;
        let ns_pid = group_ns_pid.unwrap_or(ns_tid);

        self.entries[slot] = PidNsEntry {
            global_tgid,
            global_tid,
            ns_pid,
            ns_tid,
            occupied: true,
        };
        self.len += 1;
        self.next_ns_pid = next;
        Ok((ns_pid, ns_tid))
    }

    /// Removes the entry for `global_tid` when that task exits.
    ///
    /// Does not rewind `next_ns_pid`, avoiding immediate PID reuse.
    pub fn unregister_task(&mut self, global_tid: u32) -> bool {
        let mut i = 0;
        while i < MAX_PID_NS_ENTRIES {
            if self.entries[i].occupied && self.entries[i].global_tid == global_tid {
                self.entries[i] = PidNsEntry {
                    global_tgid: 0,
                    global_tid: 0,
                    ns_pid: 0,
                    ns_tid: 0,
                    occupied: false,
                };
                self.len = self.len.saturating_sub(1);
                return true;
            }
            i += 1;
        }
        false
    }

    /// Looks up the namespace-local PID for a global `tgid`.
    #[must_use]
    pub fn lookup_pid(&self, global_tgid: u32) -> Option<u32> {
        let mut i = 0;
        while i < MAX_PID_NS_ENTRIES {
            let e = self.entries[i];
            if e.occupied && e.global_tgid == global_tgid {
                return Some(e.ns_pid);
            }
            i += 1;
        }
        None
    }

    /// Looks up the namespace-local TID for a global `tid`.
    #[must_use]
    pub fn lookup_tid(&self, global_tid: u32) -> Option<u32> {
        let mut i = 0;
        while i < MAX_PID_NS_ENTRIES {
            let e = self.entries[i];
            if e.occupied && e.global_tid == global_tid {
                return Some(e.ns_tid);
            }
            i += 1;
        }
        None
    }

    /// Looks up a parent's namespace-local PID, returning `0` when the parent
    /// resides in an ancestor PID namespace (Linux `getppid(2)` semantics).
    #[must_use]
    pub fn lookup_ppid(&self, parent_global_tgid: u32) -> u32 {
        self.lookup_pid(parent_global_tgid).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_ns_init_threads_ppid_and_unregister() {
        let mut ns = PidNamespace::new();
        assert!(ns.is_empty());
        assert_eq!(ns.register_task(0, 10), Err(PidNsError::InvalidPid));
        assert_eq!(ns.register_task(10, 0), Err(PidNsError::InvalidPid));

        // First process becomes PID 1 / TID 1; parent outside ns sees ppid == 0.
        assert_eq!(ns.register_task(100, 100), Ok((1, 1)));
        assert_eq!(ns.lookup_pid(100), Some(1));
        assert_eq!(ns.lookup_tid(100), Some(1));
        assert_eq!(ns.lookup_ppid(42), 0);

        // Idempotent re-registration for an already-tracked tid.
        assert_eq!(ns.register_task(100, 100), Ok((1, 1)));
        assert_eq!(ns.len(), 1);

        // Second process gets (2, 2) and sees init (global 100) as ppid 1.
        assert_eq!(ns.register_task(101, 101), Ok((2, 2)));
        assert_eq!(ns.lookup_ppid(100), 1);

        // Second thread in PID-1's thread group reuses ns_pid 1, gets ns_tid 3.
        assert_eq!(ns.register_task(100, 102), Ok((1, 3)));
        assert_eq!(ns.lookup_tid(102), Some(3));
        assert_eq!(ns.len(), 3);

        // Unregister frees slot without rewinding next_ns_pid.
        assert!(ns.unregister_task(101));
        assert!(!ns.unregister_task(101));
        assert_eq!(ns.lookup_pid(101), None);
        assert_eq!(ns.register_task(103, 103), Ok((4, 4)));
    }

    #[test]
    fn pid_ns_full_fails_closed() {
        let mut ns = PidNamespace::new();
        for i in 1..=(MAX_PID_NS_ENTRIES as u32) {
            assert_eq!(ns.register_task(1000 + i, 1000 + i), Ok((i, i)));
        }
        assert!(!ns.has_free_slot());
        assert_eq!(ns.register_task(9999, 9999), Err(PidNsError::Full));
        assert!(ns.unregister_task(1001));
        assert!(ns.has_free_slot());
        assert_eq!(
            ns.register_task(9999, 9999),
            Ok((MAX_PID_NS_ENTRIES as u32 + 1, MAX_PID_NS_ENTRIES as u32 + 1))
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_pid_ns_init_is_one_and_monotonic() {
        let mut ns = PidNamespace::new();
        let g1: u32 = kani::any();
        let t1: u32 = kani::any();
        let g2: u32 = kani::any();
        let t2: u32 = kani::any();
        let parent: u32 = kani::any();

        if let Ok((p1, tid1)) = ns.register_task(g1, t1) {
            assert_eq!((p1, tid1), (1, 1));
            assert_eq!(ns.lookup_pid(g1), Some(1));
            assert_eq!(ns.lookup_tid(t1), Some(1));
            if parent != g1 {
                assert_eq!(ns.lookup_ppid(parent), 0);
            } else {
                assert_eq!(ns.lookup_ppid(parent), 1);
            }
            if let Ok((p2, tid2)) = ns.register_task(g2, t2) {
                assert!(p2 >= 1 && tid2 >= 1);
                if t2 != t1 {
                    assert_eq!(tid2, 2);
                    if g2 == g1 {
                        assert_eq!(p2, 1);
                    } else {
                        assert_eq!(p2, 2);
                    }
                }
            }
        } else {
            assert!(g1 == 0 || t1 == 0);
        }
    }
}
