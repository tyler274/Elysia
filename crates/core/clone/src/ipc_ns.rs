//! Pure-safe `#![no_std]` Linux IPC namespace registry for SysV IPC objects
//! (`msg`, `sem`, `shm`) and POSIX message queues (`DAB-3469`, `M53.x`).
//!
//! All tables are fixed-capacity with zero heap allocation, zero `unsafe`, and
//! zero atomics. Each [`IpcNamespace`] instance owns independent ID spaces so
//! tasks created with `CLONE_NEWIPC` cannot observe or collide with objects in
//! any other IPC namespace.

/// Linux `IPC_PRIVATE` key (always allocates a distinct object).
pub const IPC_PRIVATE: i32 = 0;
/// Linux `IPC_CREAT` creation flag for SysV IPC objects.
pub const IPC_CREAT: i32 = 0o1000;
/// Linux `IPC_EXCL` exclusive-creation flag for SysV IPC objects.
pub const IPC_EXCL: i32 = 0o2000;

/// Linux `O_CREAT` flag for POSIX message queue creation.
pub const MQ_O_CREAT: u32 = 0o100;
/// Linux `O_EXCL` flag for exclusive POSIX message queue creation.
pub const MQ_O_EXCL: u32 = 0o200;

/// Maximum live SysV IPC entries tracked per non-initial IPC namespace.
pub const MAX_SYSV_IPC_ENTRIES: usize = 32;
/// Maximum live POSIX message queues tracked per non-initial IPC namespace.
pub const MAX_POSIX_MQ_ENTRIES: usize = 16;
/// Maximum byte length of a POSIX message queue name (including leading `/`).
pub const MAX_POSIX_MQ_NAME_LEN: usize = 32;

/// SysV IPC object class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SysVIpcKind {
    /// SysV message queue (`msgget`).
    Msg,
    /// SysV semaphore set (`semget`).
    Sem,
    /// SysV shared memory segment (`shmget`).
    Shm,
}

/// Errors returned by [`IpcNamespace`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcNsError {
    /// Invalid queue name or argument.
    InvalidValue,
    /// Object was not found and creation flag was absent.
    NotFound,
    /// Exclusive creation requested for an existing key or queue name.
    AlreadyExists,
    /// Namespace table reached fixed capacity.
    Full,
    /// Monotonic object ID counter exhausted its integer range.
    Exhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SysVIpcEntry {
    kind: SysVIpcKind,
    key: i32,
    id: i32,
    mode: u16,
    occupied: bool,
}

const EMPTY_SYSV_ENTRY: SysVIpcEntry = SysVIpcEntry {
    kind: SysVIpcKind::Msg,
    key: 0,
    id: 0,
    mode: 0,
    occupied: false,
};

/// Metadata for a POSIX message queue registered in an [`IpcNamespace`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PosixMqMeta {
    /// Namespace-local queue identifier.
    pub id: u32,
    /// Permission mode bits (`0o777` mask).
    pub mode: u16,
    /// Configured maximum queued messages.
    pub maxmsg: u32,
    /// Configured maximum message payload size in bytes.
    pub msgsize: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PosixMqEntry {
    name: [u8; MAX_POSIX_MQ_NAME_LEN],
    name_len: u8,
    meta: PosixMqMeta,
    occupied: bool,
}

const EMPTY_MQ_ENTRY: PosixMqEntry = PosixMqEntry {
    name: [0; MAX_POSIX_MQ_NAME_LEN],
    name_len: 0,
    meta: PosixMqMeta {
        id: 0,
        mode: 0,
        maxmsg: 0,
        msgsize: 0,
    },
    occupied: false,
};

/// Validates a POSIX message queue name per `mq_overview(7)`: must start with
/// `/`, contain at least one additional byte, contain no other `/` or `\0`, and
/// fit within [`MAX_POSIX_MQ_NAME_LEN`].
pub fn validate_mq_name(name: &[u8]) -> Result<(), IpcNsError> {
    if name.len() < 2 || name.len() > MAX_POSIX_MQ_NAME_LEN || name[0] != b'/' {
        return Err(IpcNsError::InvalidValue);
    }
    let mut i = 1;
    while i < name.len() {
        let b = name[i];
        if b == b'/' || b == 0 {
            return Err(IpcNsError::InvalidValue);
        }
        i += 1;
    }
    Ok(())
}

/// Fixed-capacity IPC namespace isolating SysV IPC keys/IDs and POSIX message
/// queue names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpcNamespace {
    sysv: [SysVIpcEntry; MAX_SYSV_IPC_ENTRIES],
    sysv_len: usize,
    next_sysv_id: i32,
    mq: [PosixMqEntry; MAX_POSIX_MQ_ENTRIES],
    mq_len: usize,
    next_mq_id: u32,
}

impl Default for IpcNamespace {
    fn default() -> Self {
        Self::new()
    }
}

impl IpcNamespace {
    /// Creates an empty IPC namespace with monotonic IDs starting at `1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sysv: [EMPTY_SYSV_ENTRY; MAX_SYSV_IPC_ENTRIES],
            sysv_len: 0,
            next_sysv_id: 1,
            mq: [EMPTY_MQ_ENTRY; MAX_POSIX_MQ_ENTRIES],
            mq_len: 0,
            next_mq_id: 1,
        }
    }

    /// Returns the number of live SysV IPC objects in this namespace.
    #[must_use]
    pub const fn sysv_len(&self) -> usize {
        self.sysv_len
    }

    /// Returns the number of live POSIX message queues in this namespace.
    #[must_use]
    pub const fn mq_len(&self) -> usize {
        self.mq_len
    }

    /// Looks up or creates a SysV IPC object inside this namespace.
    ///
    /// Returns `(id, created)`. `IPC_PRIVATE` always allocates a distinct ID.
    pub fn sysv_get_or_create(
        &mut self,
        kind: SysVIpcKind,
        key: i32,
        flags: i32,
        mode: u16,
    ) -> Result<(i32, bool), IpcNsError> {
        let creat = (flags & IPC_CREAT) != 0;
        let excl = (flags & IPC_EXCL) != 0;

        let mut free_idx: Option<usize> = None;
        let mut i = 0;
        while i < MAX_SYSV_IPC_ENTRIES {
            let e = self.sysv[i];
            if e.occupied {
                if key != IPC_PRIVATE && e.kind == kind && e.key == key {
                    if creat && excl {
                        return Err(IpcNsError::AlreadyExists);
                    }
                    return Ok((e.id, false));
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
            i += 1;
        }

        if key != IPC_PRIVATE && !creat {
            return Err(IpcNsError::NotFound);
        }
        let Some(slot) = free_idx else {
            return Err(IpcNsError::Full);
        };
        let id = self.next_sysv_id;
        let next = self
            .next_sysv_id
            .checked_add(1)
            .ok_or(IpcNsError::Exhausted)?;
        self.sysv[slot] = SysVIpcEntry {
            kind,
            key,
            id,
            mode: mode & 0o777,
            occupied: true,
        };
        self.next_sysv_id = next;
        self.sysv_len += 1;
        Ok((id, true))
    }

    /// Returns the mode bits for a live SysV IPC object in this namespace.
    #[must_use]
    pub fn sysv_lookup_mode(&self, kind: SysVIpcKind, id: i32) -> Option<u16> {
        let mut i = 0;
        while i < MAX_SYSV_IPC_ENTRIES {
            let e = self.sysv[i];
            if e.occupied && e.kind == kind && e.id == id {
                return Some(e.mode);
            }
            i += 1;
        }
        None
    }

    /// Removes a SysV IPC object (`IPC_RMID`) without rewinding `next_sysv_id`.
    pub fn sysv_remove(&mut self, kind: SysVIpcKind, id: i32) -> Result<(), IpcNsError> {
        let mut i = 0;
        while i < MAX_SYSV_IPC_ENTRIES {
            let e = self.sysv[i];
            if e.occupied && e.kind == kind && e.id == id {
                self.sysv[i] = EMPTY_SYSV_ENTRY;
                self.sysv_len -= 1;
                return Ok(());
            }
            i += 1;
        }
        Err(IpcNsError::NotFound)
    }

    /// Opens or creates a POSIX message queue inside this namespace.
    ///
    /// Returns `(meta, created)`.
    pub fn mq_open(
        &mut self,
        name: &[u8],
        flags: u32,
        mode: u16,
        maxmsg: u32,
        msgsize: u32,
    ) -> Result<(PosixMqMeta, bool), IpcNsError> {
        validate_mq_name(name)?;
        let creat = (flags & MQ_O_CREAT) != 0;
        let excl = (flags & MQ_O_EXCL) != 0;

        let mut free_idx: Option<usize> = None;
        let mut i = 0;
        while i < MAX_POSIX_MQ_ENTRIES {
            let e = &self.mq[i];
            if e.occupied {
                if &e.name[..e.name_len as usize] == name {
                    if creat && excl {
                        return Err(IpcNsError::AlreadyExists);
                    }
                    return Ok((e.meta, false));
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
            i += 1;
        }

        if !creat {
            return Err(IpcNsError::NotFound);
        }
        if maxmsg == 0 || msgsize == 0 {
            return Err(IpcNsError::InvalidValue);
        }
        let Some(slot) = free_idx else {
            return Err(IpcNsError::Full);
        };
        let id = self.next_mq_id;
        let next = self
            .next_mq_id
            .checked_add(1)
            .ok_or(IpcNsError::Exhausted)?;
        let mut stored_name = [0u8; MAX_POSIX_MQ_NAME_LEN];
        stored_name[..name.len()].copy_from_slice(name);
        let meta = PosixMqMeta {
            id,
            mode: mode & 0o777,
            maxmsg,
            msgsize,
        };
        self.mq[slot] = PosixMqEntry {
            name: stored_name,
            name_len: name.len() as u8,
            meta,
            occupied: true,
        };
        self.next_mq_id = next;
        self.mq_len += 1;
        Ok((meta, true))
    }

    /// Looks up a POSIX message queue by name inside this namespace.
    #[must_use]
    pub fn mq_lookup(&self, name: &[u8]) -> Option<PosixMqMeta> {
        let mut i = 0;
        while i < MAX_POSIX_MQ_ENTRIES {
            let e = &self.mq[i];
            if e.occupied && &e.name[..e.name_len as usize] == name {
                return Some(e.meta);
            }
            i += 1;
        }
        None
    }

    /// Unlinks a POSIX message queue by name without rewinding `next_mq_id`.
    pub fn mq_unlink(&mut self, name: &[u8]) -> Result<(), IpcNsError> {
        validate_mq_name(name)?;
        let mut i = 0;
        while i < MAX_POSIX_MQ_ENTRIES {
            let e = &self.mq[i];
            if e.occupied && &e.name[..e.name_len as usize] == name {
                self.mq[i] = EMPTY_MQ_ENTRY;
                self.mq_len -= 1;
                return Ok(());
            }
            i += 1;
        }
        Err(IpcNsError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysv_ipc_isolated_across_namespaces() {
        let mut ns_a = IpcNamespace::new();
        let mut ns_b = IpcNamespace::new();

        assert_eq!(
            ns_a.sysv_get_or_create(SysVIpcKind::Shm, 0x1234, 0, 0o600),
            Err(IpcNsError::NotFound)
        );
        let (id_a, created_a) = ns_a
            .sysv_get_or_create(SysVIpcKind::Shm, 0x1234, IPC_CREAT | IPC_EXCL, 0o600)
            .unwrap();
        assert!(created_a);
        assert_eq!(id_a, 1);

        // Same key in a different namespace creates an independent object.
        let (id_b, created_b) = ns_b
            .sysv_get_or_create(SysVIpcKind::Shm, 0x1234, IPC_CREAT | IPC_EXCL, 0o644)
            .unwrap();
        assert!(created_b);
        assert_eq!(ns_a.sysv_lookup_mode(SysVIpcKind::Shm, id_a), Some(0o600));
        assert_eq!(ns_b.sysv_lookup_mode(SysVIpcKind::Shm, id_b), Some(0o644));

        // Same namespace rejects IPC_CREAT | IPC_EXCL collision.
        assert_eq!(
            ns_a.sysv_get_or_create(SysVIpcKind::Shm, 0x1234, IPC_CREAT | IPC_EXCL, 0o600),
            Err(IpcNsError::AlreadyExists)
        );
        // Removing in A does not affect B and does not rewind IDs.
        assert_eq!(ns_a.sysv_remove(SysVIpcKind::Shm, id_a), Ok(()));
        assert_eq!(ns_a.sysv_lookup_mode(SysVIpcKind::Shm, id_a), None);
        assert_eq!(ns_b.sysv_lookup_mode(SysVIpcKind::Shm, id_b), Some(0o644));
        let (id_a2, _) = ns_a
            .sysv_get_or_create(SysVIpcKind::Shm, IPC_PRIVATE, 0, 0o600)
            .unwrap();
        assert_eq!(id_a2, 2);
    }

    #[test]
    fn posix_mq_isolated_and_name_validated() {
        let mut ns_a = IpcNamespace::new();
        let mut ns_b = IpcNamespace::new();

        for bad in [b"".as_slice(), b"/", b"no-slash", b"/a/b", b"/a\0b"] {
            assert_eq!(validate_mq_name(bad), Err(IpcNsError::InvalidValue));
        }
        let (m_a, created_a) = ns_a
            .mq_open(b"/nix-q", MQ_O_CREAT | MQ_O_EXCL, 0o600, 10, 256)
            .unwrap();
        assert!(created_a);
        assert_eq!(ns_b.mq_lookup(b"/nix-q"), None);

        let (m_b, created_b) = ns_b
            .mq_open(b"/nix-q", MQ_O_CREAT | MQ_O_EXCL, 0o640, 4, 128)
            .unwrap();
        assert!(created_b);
        assert_eq!(m_a.mode, 0o600);
        assert_eq!(m_b.mode, 0o640);

        assert_eq!(
            ns_a.mq_open(b"/nix-q", MQ_O_CREAT | MQ_O_EXCL, 0o600, 10, 256),
            Err(IpcNsError::AlreadyExists)
        );
        assert_eq!(ns_a.mq_unlink(b"/nix-q"), Ok(()));
        assert_eq!(ns_a.mq_lookup(b"/nix-q"), None);
        assert_eq!(ns_b.mq_lookup(b"/nix-q"), Some(m_b));
        let (m_a2, _) = ns_a.mq_open(b"/nix-q", MQ_O_CREAT, 0o600, 1, 64).unwrap();
        assert_eq!(m_a2.id, 2);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_ipc_ns_sysv_isolation_and_monotonic_id() {
        let mut ns_a = IpcNamespace::new();
        let mut ns_b = IpcNamespace::new();
        let key: i32 = kani::any();
        let mode: u16 = kani::any();

        let (id1, c1) = ns_a
            .sysv_get_or_create(SysVIpcKind::Shm, key, IPC_CREAT | IPC_EXCL, mode)
            .unwrap();
        assert!(c1);
        assert_eq!(id1, 1);

        let (id_b, cb) = ns_b
            .sysv_get_or_create(SysVIpcKind::Shm, key, IPC_CREAT | IPC_EXCL, mode)
            .unwrap();
        assert!(cb);
        assert_eq!(id_b, 1);

        if key != IPC_PRIVATE {
            assert_eq!(
                ns_a.sysv_get_or_create(SysVIpcKind::Shm, key, IPC_CREAT | IPC_EXCL, mode),
                Err(IpcNsError::AlreadyExists)
            );
        }
        assert_eq!(ns_a.sysv_remove(SysVIpcKind::Shm, id1), Ok(()));
        assert_eq!(ns_a.sysv_lookup_mode(SysVIpcKind::Shm, id1), None);
        assert!(ns_b.sysv_lookup_mode(SysVIpcKind::Shm, id_b).is_some());

        let (id2, c2) = ns_a
            .sysv_get_or_create(SysVIpcKind::Shm, key, IPC_CREAT, mode)
            .unwrap();
        assert!(c2);
        assert_eq!(id2, 2);
    }
}
