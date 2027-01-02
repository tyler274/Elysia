//! Linux `x86_64` System V IPC constants, credential checks, and pure-safe
//! little-endian structure codecs.

/// Special IPC key allocating a new private object.
pub const IPC_PRIVATE: i32 = 0;
/// Create object if key does not already exist.
pub const IPC_CREAT: i32 = 0o1000;
/// Fail with `EEXIST` if used with `IPC_CREAT` and key exists.
pub const IPC_EXCL: i32 = 0o2000;
/// Non-blocking `semop` flag.
pub const IPC_NOWAIT: i16 = 0o4000;

/// Remove identifier immediately (or mark `SHM_DEST` for shm).
pub const IPC_RMID: i32 = 0;
/// Set `ipc_perm` fields.
pub const IPC_SET: i32 = 1;
/// Copy `semid_ds` / `shmid_ds` to userspace.
pub const IPC_STAT: i32 = 2;
/// Return global IPC limits.
pub const IPC_INFO: i32 = 3;

/// `semctl` get last modifying PID.
pub const GETPID: i32 = 11;
/// `semctl` get single semaphore value.
pub const GETVAL: i32 = 12;
/// `semctl` get all semaphore values.
pub const GETALL: i32 = 13;
/// `semctl` get count waiting for value > 0.
pub const GETNCNT: i32 = 14;
/// `semctl` get count waiting for value == 0.
pub const GETZCNT: i32 = 15;
/// `semctl` set single semaphore value.
pub const SETVAL: i32 = 16;
/// `semctl` set all semaphore values.
pub const SETALL: i32 = 17;
/// `semctl` stat by table index.
pub const SEM_STAT: i32 = 18;
/// `semctl` return `seminfo`.
pub const SEM_INFO: i32 = 19;

/// `shmctl` stat by table index.
pub const SHM_STAT: i32 = 13;
/// `shmctl` return `shminfo`.
pub const SHM_INFO: i32 = 14;

/// `semop` undo adjustment flag.
pub const SEM_UNDO: i16 = 0x1000;

/// `shmat` read-only mapping flag.
pub const SHM_RDONLY: i32 = 0o10000;
/// `shmat` round down address to page boundary.
pub const SHM_RND: i32 = 0o20000;
/// `shmat` replace existing mapping flag.
pub const SHM_REMAP: i32 = 0o40000;
/// `shmat` executable mapping flag.
pub const SHM_EXEC: i32 = 0o100000;

/// `shm_perm.mode` bit indicating segment is marked for deferred removal.
pub const SHM_DEST: u16 = 0o1000;

/// Maximum live semaphore sets.
pub const MAX_SEM_SETS: usize = 128;
/// Maximum semaphores per set.
pub const MAX_SEMS_PER_SET: usize = 64;
/// Maximum value of a single SysV semaphore.
pub const SEMVMX: i32 = 32_767;
/// Maximum operations in one `semop`/`semtimedop` call.
pub const MAX_SEM_OPS: usize = 64;
/// Maximum tracked `SEM_UNDO` entries across the table.
pub const MAX_SEM_UNDO_ENTRIES: usize = 1_024;

/// Maximum live shared-memory segments.
pub const MAX_SHM_SEGS: usize = 128;
/// Minimum shared-memory segment size in bytes.
pub const SHMMIN: usize = 1;
/// Maximum single shared-memory segment size in bytes (256 MiB).
pub const SHMMAX: usize = 256 * 1024 * 1024;
/// Total shared-memory cap across all segments (pages of 4096 B).
pub const SHMALL: usize = (MAX_SHM_SEGS * SHMMAX) / 4096;

/// Size of Linux `x86_64` `struct sembuf` in bytes.
pub const SEMBUF_BYTES: usize = 6;
/// Size of Linux `x86_64` `struct semid64_ds` in bytes.
pub const SEMID64_DS_BYTES: usize = 104;
/// Size of Linux `x86_64` `struct shmid64_ds` in bytes.
pub const SHMID64_DS_BYTES: usize = 112;
/// Size of Linux `x86_64` `struct seminfo` in bytes.
pub const SEMINFO_BYTES: usize = 40;
/// Size of Linux `x86_64` `struct shminfo` in bytes.
pub const SHMINFO_BYTES: usize = 48;

/// Caller identity passed from the kernel syscall facade.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IpcCred {
    /// Effective user ID.
    pub uid: u32,
    /// Effective group ID.
    pub gid: u32,
    /// Process TGID.
    pub pid: u32,
}

/// Ownership and permission bits matching Linux `struct ipc64_perm`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IpcPerm {
    /// Numeric IPC key.
    pub key: i32,
    /// Owner UID.
    pub uid: u32,
    /// Owner GID.
    pub gid: u32,
    /// Creator UID.
    pub cuid: u32,
    /// Creator GID.
    pub cgid: u32,
    /// Permission and status bits.
    pub mode: u16,
    /// Sequence number for identifier uniqueness.
    pub seq: u16,
}

impl IpcPerm {
    /// Create permissions owned by `cred` with `mode & 0o777`.
    #[must_use]
    pub const fn new(key: i32, cred: IpcCred, mode: u16, seq: u16) -> Self {
        Self {
            key,
            uid: cred.uid,
            gid: cred.gid,
            cuid: cred.uid,
            cgid: cred.gid,
            mode: mode & 0o777,
            seq,
        }
    }

    /// Return `true` if `cred` may perform `IPC_SET` or `IPC_RMID`.
    #[must_use]
    pub const fn can_admin(&self, cred: IpcCred) -> bool {
        cred.uid == 0 || cred.uid == self.uid || cred.uid == self.cuid
    }

    /// Check POSIX r/w bits (`want_read`, `want_write`) for `cred`.
    #[must_use]
    pub const fn check_access(&self, cred: IpcCred, want_read: bool, want_write: bool) -> bool {
        if cred.uid == 0 {
            return true;
        }
        let shift = if cred.uid == self.uid || cred.uid == self.cuid {
            6
        } else if cred.gid == self.gid || cred.gid == self.cgid {
            3
        } else {
            0
        };
        let granted = (self.mode >> shift) & 0o7;
        let read_ok = !want_read || (granted & 0o4) != 0;
        let write_ok = !want_write || (granted & 0o2) != 0;
        read_ok && write_ok
    }

    /// Encode into the leading 48 bytes of an `ipc64_perm` struct (LE).
    #[must_use]
    pub fn encode_into(&self) -> [u8; 48] {
        let mut buf = [0u8; 48];
        buf[0..4].copy_from_slice(&self.key.to_le_bytes());
        buf[4..8].copy_from_slice(&self.uid.to_le_bytes());
        buf[8..12].copy_from_slice(&self.gid.to_le_bytes());
        buf[12..16].copy_from_slice(&self.cuid.to_le_bytes());
        buf[16..20].copy_from_slice(&self.cgid.to_le_bytes());
        buf[20..24].copy_from_slice(&u32::from(self.mode).to_le_bytes());
        buf[24..26].copy_from_slice(&self.seq.to_le_bytes());
        buf
    }

    /// Decode `uid`, `gid`, and `mode` fields for `IPC_SET`.
    #[must_use]
    pub fn decode_set_fields(buf: &[u8]) -> Option<(u32, u32, u16)> {
        if buf.len() < 24 {
            return None;
        }
        let uid = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let gid = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let mode_raw = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
        Some((uid, gid, (mode_raw as u16) & 0o777))
    }
}

/// Decoded Linux `struct sembuf`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Sembuf {
    /// Semaphore index within the set.
    pub sem_num: u16,
    /// Delta to add (negative waits/decrements, zero waits for 0, positive posts).
    pub sem_op: i16,
    /// Operation flags (`IPC_NOWAIT`, `SEM_UNDO`).
    pub sem_flg: i16,
}

impl Sembuf {
    /// Decode one 6-byte little-endian `struct sembuf`.
    #[must_use]
    pub fn decode(bytes: &[u8; SEMBUF_BYTES]) -> Self {
        Self {
            sem_num: u16::from_le_bytes([bytes[0], bytes[1]]),
            sem_op: i16::from_le_bytes([bytes[2], bytes[3]]),
            sem_flg: i16::from_le_bytes([bytes[4], bytes[5]]),
        }
    }

    /// Encode into 6 little-endian bytes.
    #[must_use]
    pub fn encode(self) -> [u8; SEMBUF_BYTES] {
        let mut out = [0u8; SEMBUF_BYTES];
        out[0..2].copy_from_slice(&self.sem_num.to_le_bytes());
        out[2..4].copy_from_slice(&self.sem_op.to_le_bytes());
        out[4..6].copy_from_slice(&self.sem_flg.to_le_bytes());
        out
    }
}

/// Encode `semid64_ds` into 104 little-endian bytes matching Linux `x86_64`.
#[must_use]
pub fn encode_semid64_ds(
    perm: &IpcPerm,
    otime: u64,
    ctime: u64,
    nsems: u64,
) -> [u8; SEMID64_DS_BYTES] {
    let mut out = [0u8; SEMID64_DS_BYTES];
    out[0..48].copy_from_slice(&perm.encode_into());
    out[48..56].copy_from_slice(&otime.to_le_bytes());
    out[64..72].copy_from_slice(&ctime.to_le_bytes());
    out[80..88].copy_from_slice(&nsems.to_le_bytes());
    out
}

/// Encode `shmid64_ds` into 112 little-endian bytes matching Linux `x86_64`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn encode_shmid64_ds(
    perm: &IpcPerm,
    segsz: usize,
    atime: u64,
    dtime: u64,
    ctime: u64,
    cpid: u32,
    lpid: u32,
    nattch: u64,
) -> [u8; SHMID64_DS_BYTES] {
    let mut out = [0u8; SHMID64_DS_BYTES];
    out[0..48].copy_from_slice(&perm.encode_into());
    out[48..56].copy_from_slice(&(segsz as u64).to_le_bytes());
    out[56..64].copy_from_slice(&atime.to_le_bytes());
    out[64..72].copy_from_slice(&dtime.to_le_bytes());
    out[72..80].copy_from_slice(&ctime.to_le_bytes());
    out[80..84].copy_from_slice(&cpid.to_le_bytes());
    out[84..88].copy_from_slice(&lpid.to_le_bytes());
    out[88..96].copy_from_slice(&nattch.to_le_bytes());
    out
}

/// Encode `seminfo` into 40 little-endian bytes.
#[must_use]
pub fn encode_seminfo(semusz: i32, semaem: i32) -> [u8; SEMINFO_BYTES] {
    let mut out = [0u8; SEMINFO_BYTES];
    let semmni = MAX_SEM_SETS as i32;
    let semmns = (MAX_SEM_SETS * MAX_SEMS_PER_SET) as i32;
    let semmsl = MAX_SEMS_PER_SET as i32;
    let semopm = MAX_SEM_OPS as i32;
    let semmnu = MAX_SEM_UNDO_ENTRIES as i32;
    out[0..4].copy_from_slice(&semmni.to_le_bytes());
    out[4..8].copy_from_slice(&semmni.to_le_bytes());
    out[8..12].copy_from_slice(&semmns.to_le_bytes());
    out[12..16].copy_from_slice(&semmnu.to_le_bytes());
    out[16..20].copy_from_slice(&semmsl.to_le_bytes());
    out[20..24].copy_from_slice(&semopm.to_le_bytes());
    out[24..28].copy_from_slice(&semmni.to_le_bytes());
    out[28..32].copy_from_slice(&semusz.to_le_bytes());
    out[32..36].copy_from_slice(&SEMVMX.to_le_bytes());
    out[36..40].copy_from_slice(&semaem.to_le_bytes());
    out
}

/// Encode `shminfo` into 48 little-endian bytes matching Linux `x86_64`.
#[must_use]
pub fn encode_shminfo() -> [u8; SHMINFO_BYTES] {
    let mut out = [0u8; SHMINFO_BYTES];
    out[0..8].copy_from_slice(&(SHMMAX as u64).to_le_bytes());
    out[8..16].copy_from_slice(&(SHMMIN as u64).to_le_bytes());
    out[16..24].copy_from_slice(&(MAX_SHM_SEGS as u64).to_le_bytes());
    out[24..32].copy_from_slice(&(MAX_SHM_SEGS as u64).to_le_bytes());
    out[32..40].copy_from_slice(&(SHMALL as u64).to_le_bytes());
    out
}
