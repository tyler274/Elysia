//! Pure-safe System V shared-memory metadata table with attach/detach
//! accounting and deferred `IPC_RMID` reclamation.

use alloc::collections::BTreeMap;

use crate::IpcError;
use crate::uapi::{
    IPC_CREAT, IPC_EXCL, IPC_PRIVATE, IpcCred, IpcPerm, MAX_SHM_SEGS, SHM_DEST, SHMMAX, SHMMIN,
};

/// One shared-memory segment metadata record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShmSegment {
    /// Public shared-memory identifier (`shmid`).
    pub id: i32,
    /// Ownership and permission record (includes `SHM_DEST` bit).
    pub perm: IpcPerm,
    /// Requested segment size in bytes.
    pub size: usize,
    /// Last attach timestamp (seconds).
    pub atime: u64,
    /// Last detach timestamp (seconds).
    pub dtime: u64,
    /// Last change timestamp (seconds).
    pub ctime: u64,
    /// Creator PID.
    pub cpid: u32,
    /// Last attach/detach PID.
    pub lpid: u32,
    /// Active attachment count.
    pub nattch: u64,
    /// True once `IPC_RMID` has been requested (reclaimed when `nattch == 0`).
    pub marked_dest: bool,
}

/// Active attachment record keyed by `(pid, addr)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShmAttachment {
    /// Attached segment ID.
    pub shmid: i32,
    /// Mapped byte length.
    pub size: usize,
    /// True when attached with `SHM_RDONLY`.
    pub readonly: bool,
}

/// Outcome of `record_detach`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DetachOutcome {
    /// Detached segment ID.
    pub shmid: i32,
    /// Mapped byte length to unmap from the caller's address space.
    pub size: usize,
    /// True when the segment was `SHM_DEST` and `nattch` reached zero.
    pub reclaim_backing: bool,
}

/// Bounded System V shared-memory metadata table.
#[derive(Clone, Debug, Default)]
pub struct ShmTable {
    segs: BTreeMap<i32, ShmSegment>,
    attaches: BTreeMap<(u32, usize), ShmAttachment>,
    next_seq: u16,
    next_slot: i32,
}

impl ShmTable {
    /// Construct an empty shared-memory metadata table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            segs: BTreeMap::new(),
            attaches: BTreeMap::new(),
            next_seq: 0,
            next_slot: 0,
        }
    }

    /// Number of live shared-memory segments.
    #[must_use]
    pub fn len(&self) -> usize {
        self.segs.len()
    }

    /// Return `true` when no segments exist.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.segs.is_empty()
    }

    /// Create or look up a shared-memory segment (`shmget`).
    pub fn shmget(
        &mut self,
        key: i32,
        size: usize,
        shmflg: i32,
        cred: IpcCred,
        now_sec: u64,
    ) -> Result<(i32, bool), IpcError> {
        let create = (shmflg & IPC_CREAT) != 0;
        let excl = (shmflg & IPC_EXCL) != 0;

        if key != IPC_PRIVATE
            && let Some(existing) = self
                .segs
                .values()
                .find(|s| s.perm.key == key && !s.marked_dest)
        {
            if create && excl {
                return Err(IpcError::AlreadyExists);
            }
            if !existing.perm.check_access(cred, true, false) {
                return Err(IpcError::PermissionDenied);
            }
            if size > existing.size {
                return Err(IpcError::InvalidArgument);
            }
            return Ok((existing.id, false));
        }

        if key != IPC_PRIVATE && !create {
            return Err(IpcError::NotFound);
        }
        if !(SHMMIN..=SHMMAX).contains(&size) {
            return Err(IpcError::InvalidArgument);
        }
        if self.segs.len() >= MAX_SHM_SEGS {
            return Err(IpcError::NoSpace);
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let id = self.alloc_id();
        let mode = (shmflg & 0o777) as u16;
        self.segs.insert(
            id,
            ShmSegment {
                id,
                perm: IpcPerm::new(key, cred, mode, seq),
                size,
                atime: 0,
                dtime: 0,
                ctime: now_sec,
                cpid: cred.pid,
                lpid: 0,
                nattch: 0,
                marked_dest: false,
            },
        );
        Ok((id, true))
    }

    fn alloc_id(&mut self) -> i32 {
        let mut candidate = if self.next_slot <= 0 {
            1
        } else {
            self.next_slot
        };
        while self.segs.contains_key(&candidate) {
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

    /// Validate attach permissions and return the segment size.
    pub fn prepare_attach(
        &self,
        shmid: i32,
        readonly: bool,
        cred: IpcCred,
    ) -> Result<usize, IpcError> {
        let seg = self.segs.get(&shmid).ok_or(IpcError::InvalidArgument)?;
        if !seg.perm.check_access(cred, true, !readonly) {
            return Err(IpcError::PermissionDenied);
        }
        Ok(seg.size)
    }

    /// Record a completed `shmat` mapping at `(cred.pid, addr)`.
    pub fn record_attach(
        &mut self,
        shmid: i32,
        addr: usize,
        readonly: bool,
        cred: IpcCred,
        now_sec: u64,
    ) -> Result<(), IpcError> {
        let seg = self.segs.get_mut(&shmid).ok_or(IpcError::InvalidArgument)?;
        seg.nattch = seg.nattch.saturating_add(1);
        seg.atime = now_sec;
        seg.lpid = cred.pid;
        self.attaches.insert(
            (cred.pid, addr),
            ShmAttachment {
                shmid,
                size: seg.size,
                readonly,
            },
        );
        Ok(())
    }

    /// Record a `shmdt` detach and report whether the backing should be freed.
    pub fn record_detach(
        &mut self,
        pid: u32,
        addr: usize,
        now_sec: u64,
    ) -> Result<DetachOutcome, IpcError> {
        let attach = self
            .attaches
            .remove(&(pid, addr))
            .ok_or(IpcError::InvalidArgument)?;
        let mut reclaim_backing = false;
        if let Some(seg) = self.segs.get_mut(&attach.shmid) {
            seg.nattch = seg.nattch.saturating_sub(1);
            seg.dtime = now_sec;
            seg.lpid = pid;
            if seg.marked_dest && seg.nattch == 0 {
                reclaim_backing = true;
            }
        }
        if reclaim_backing {
            self.segs.remove(&attach.shmid);
        }
        Ok(DetachOutcome {
            shmid: attach.shmid,
            size: attach.size,
            reclaim_backing,
        })
    }

    /// Return a cloned snapshot for `IPC_STAT`.
    pub fn stat(&self, shmid: i32, cred: IpcCred) -> Result<ShmSegment, IpcError> {
        let seg = self.segs.get(&shmid).ok_or(IpcError::InvalidArgument)?;
        if !seg.perm.check_access(cred, true, false) {
            return Err(IpcError::PermissionDenied);
        }
        Ok(seg.clone())
    }

    /// Return a cloned snapshot by table index for `SHM_STAT`.
    pub fn stat_by_index(&self, index: usize, cred: IpcCred) -> Result<ShmSegment, IpcError> {
        let seg = self
            .segs
            .values()
            .nth(index)
            .ok_or(IpcError::InvalidArgument)?;
        if !seg.perm.check_access(cred, true, false) {
            return Err(IpcError::PermissionDenied);
        }
        Ok(seg.clone())
    }

    /// Update `uid`, `gid`, and `mode` (`IPC_SET`).
    pub fn set_perm(
        &mut self,
        shmid: i32,
        uid: u32,
        gid: u32,
        mode: u16,
        cred: IpcCred,
        now_sec: u64,
    ) -> Result<(), IpcError> {
        let seg = self.segs.get_mut(&shmid).ok_or(IpcError::InvalidArgument)?;
        if !seg.perm.can_admin(cred) {
            return Err(IpcError::NotPermitted);
        }
        let dest_bit = seg.perm.mode & SHM_DEST;
        seg.perm.uid = uid;
        seg.perm.gid = gid;
        seg.perm.mode = (mode & 0o777) | dest_bit;
        seg.ctime = now_sec;
        Ok(())
    }

    /// Mark segment for deferred removal (`IPC_RMID`); returns `true` when it
    /// can be reclaimed immediately (`nattch == 0`).
    pub fn mark_remove(&mut self, shmid: i32, cred: IpcCred) -> Result<bool, IpcError> {
        let seg = self.segs.get_mut(&shmid).ok_or(IpcError::InvalidArgument)?;
        if !seg.perm.can_admin(cred) {
            return Err(IpcError::NotPermitted);
        }
        seg.marked_dest = true;
        seg.perm.mode |= SHM_DEST;
        if seg.nattch == 0 {
            self.segs.remove(&shmid);
            return Ok(true);
        }
        Ok(false)
    }

    /// Total live byte size across all segments.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.segs
            .values()
            .fold(0usize, |acc, s| acc.saturating_add(s.size))
    }
}
