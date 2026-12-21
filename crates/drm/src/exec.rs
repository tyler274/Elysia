//! `drm_exec` wound-wait (`WW-mutex`) deadlock-free lock acquisition context.
//!
//! Mirrors the wound-wait semantics of Linux `v7.4` `drivers/gpu/drm/drm_exec.c`.

/// Outcome of attempting to acquire a wound-wait mutex.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WwLockOutcome {
    /// Acquired a free object mutex.
    Acquired,
    /// Object was already held by the same ticket (`EALREADY`).
    AlreadyLocked,
    /// Caller has higher (younger) ticket than holder and must back off (`EDEADLK`).
    BackOff,
    /// Caller has lower (older) ticket than holder and wounded it.
    WoundHolder,
}

/// Errors returned by [`DrmExecCtx`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecError {
    /// Invalid object ID or table full.
    TableFull,
    /// Caller hit contention and must unwind before retrying (`EDEADLK`).
    Contended(u32),
    /// Invalid ticket (`0` is reserved).
    InvalidTicket,
}

/// Single wound-wait mutex state tracking owning ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct WwMutex {
    owner_ticket: u64,
    wounded: bool,
}

impl WwMutex {
    /// Creates an unlocked WW-mutex.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            owner_ticket: 0,
            wounded: false,
        }
    }

    /// Returns the owning ticket (`0` when unlocked).
    #[must_use]
    pub const fn owner_ticket(self) -> u64 {
        self.owner_ticket
    }

    /// Returns `true` when an older contender has wounded the current holder.
    #[must_use]
    pub const fn is_wounded(self) -> bool {
        self.wounded
    }

    /// Attempts to acquire this mutex for non-zero `ticket`.
    pub fn lock(&mut self, ticket: u64) -> Result<WwLockOutcome, ExecError> {
        if ticket == 0 {
            return Err(ExecError::InvalidTicket);
        }
        if self.owner_ticket == 0 {
            self.owner_ticket = ticket;
            self.wounded = false;
            return Ok(WwLockOutcome::Acquired);
        }
        if self.owner_ticket == ticket {
            return Ok(WwLockOutcome::AlreadyLocked);
        }
        if ticket < self.owner_ticket {
            self.wounded = true;
            Ok(WwLockOutcome::WoundHolder)
        } else {
            Ok(WwLockOutcome::BackOff)
        }
    }

    /// Releases this mutex if held by `ticket`.
    pub fn unlock(&mut self, ticket: u64) -> bool {
        if self.owner_ticket == ticket && ticket != 0 {
            self.owner_ticket = 0;
            self.wounded = false;
            true
        } else {
            false
        }
    }
}

/// Bounded `drm_exec` acquisition context recording held object IDs and
/// ensuring deterministic rollback on contention or finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrmExecCtx<const MAX: usize> {
    ticket: u64,
    held: [Option<u32>; MAX],
    len: usize,
    contended: Option<u32>,
}

impl<const MAX: usize> DrmExecCtx<MAX> {
    /// Starts a new `drm_exec` transaction with non-zero monotonic `ticket`.
    pub const fn begin(ticket: u64) -> Result<Self, ExecError> {
        if ticket == 0 {
            return Err(ExecError::InvalidTicket);
        }
        Ok(Self {
            ticket,
            held: [None; MAX],
            len: 0,
            contended: None,
        })
    }

    /// Transaction ticket.
    #[must_use]
    pub const fn ticket(&self) -> u64 {
        self.ticket
    }

    /// Number of objects currently locked in this transaction.
    #[must_use]
    pub const fn held_count(&self) -> usize {
        self.len
    }

    /// Currently contended object ID, if waiting for backoff retry.
    #[must_use]
    pub const fn contended_obj(&self) -> Option<u32> {
        self.contended
    }

    /// Checks whether `obj_id` is already held by this context.
    #[must_use]
    pub fn holds(&self, obj_id: u32) -> bool {
        let mut i = 0;
        while i < self.len {
            if self.held[i] == Some(obj_id) {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Attempts to lock `obj_id` backed by `mutex`. On `BackOff`, records
    /// `contended = Some(obj_id)` so the caller unwinds via [`Self::unlock_all`].
    pub fn lock_obj(
        &mut self,
        obj_id: u32,
        mutex: &mut WwMutex,
    ) -> Result<WwLockOutcome, ExecError> {
        if self.holds(obj_id) {
            return Ok(WwLockOutcome::AlreadyLocked);
        }
        if self.len >= MAX {
            return Err(ExecError::TableFull);
        }
        let outcome = mutex.lock(self.ticket)?;
        match outcome {
            WwLockOutcome::Acquired | WwLockOutcome::AlreadyLocked => {
                self.held[self.len] = Some(obj_id);
                self.len += 1;
                if self.contended == Some(obj_id) {
                    self.contended = None;
                }
                Ok(outcome)
            }
            WwLockOutcome::BackOff | WwLockOutcome::WoundHolder => {
                self.contended = Some(obj_id);
                Err(ExecError::Contended(obj_id))
            }
        }
    }

    /// Releases all locks recorded in this transaction in LIFO order.
    pub fn unlock_all(&mut self, mut release: impl FnMut(u32, u64)) {
        while self.len > 0 {
            self.len -= 1;
            if let Some(id) = self.held[self.len].take() {
                release(id, self.ticket);
            }
        }
        self.contended = None;
    }
}

/// Validates that a slice of lock object IDs is strictly ascending (canonical order).
#[must_use]
pub fn is_strictly_ascending(ids: &[u32]) -> bool {
    let mut i = 1;
    while i < ids.len() {
        if ids[i] <= ids[i - 1] {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ww_mutex_wound_wait_and_exec_rollback() {
        let mut objs = [WwMutex::new(); 2];
        let mut older = DrmExecCtx::<4>::begin(1).unwrap();
        let mut younger = DrmExecCtx::<4>::begin(2).unwrap();

        assert_eq!(older.lock_obj(0, &mut objs[0]), Ok(WwLockOutcome::Acquired));
        assert_eq!(
            older.lock_obj(0, &mut objs[0]),
            Ok(WwLockOutcome::AlreadyLocked)
        );
        // Younger backs off when contending with older.
        assert_eq!(
            younger.lock_obj(0, &mut objs[0]),
            Err(ExecError::Contended(0))
        );
        assert_eq!(younger.contended_obj(), Some(0));

        // Older wounds younger when younger holds obj 1.
        assert_eq!(
            younger.lock_obj(1, &mut objs[1]),
            Ok(WwLockOutcome::Acquired)
        );
        assert_eq!(
            older.lock_obj(1, &mut objs[1]),
            Err(ExecError::Contended(1))
        );
        assert!(objs[1].is_wounded());

        younger.unlock_all(|id, tk| {
            objs[id as usize].unlock(tk);
        });
        assert_eq!(objs[1].owner_ticket(), 0);
        assert!(is_strictly_ascending(&[1, 3, 7]));
        assert!(!is_strictly_ascending(&[3, 3]));
    }
}
