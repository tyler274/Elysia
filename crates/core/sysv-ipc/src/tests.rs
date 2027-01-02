//! Unit tests for `elysia-sysv-ipc`.

use crate::IpcError;
use crate::sem::SemTable;
use crate::shm::ShmTable;
use crate::uapi::{
    IPC_CREAT, IPC_EXCL, IPC_PRIVATE, IpcCred, MAX_SEM_SETS, MAX_SHM_SEGS, SEM_UNDO, SEMBUF_BYTES,
    SEMVMX, SHM_DEST, Sembuf, encode_semid64_ds, encode_seminfo, encode_shmid64_ds, encode_shminfo,
};

fn root() -> IpcCred {
    IpcCred {
        uid: 0,
        gid: 0,
        pid: 1,
    }
}

fn user(uid: u32, pid: u32) -> IpcCred {
    IpcCred { uid, gid: uid, pid }
}

#[test]
fn semop_atomic_rollback_and_sem_undo_on_exit() {
    let mut table = SemTable::new();
    let owner = user(1000, 42);
    let semid = table
        .semget(77, 2, IPC_CREAT | IPC_EXCL | 0o600, owner, 10)
        .unwrap();
    assert_eq!(
        table.semget(77, 2, IPC_CREAT | IPC_EXCL | 0o600, owner, 11),
        Err(IpcError::AlreadyExists)
    );
    assert_eq!(
        table.semget(77, 2, 0o600, user(2000, 99), 12),
        Err(IpcError::PermissionDenied)
    );
    assert_eq!(table.semget(77, 2, 0o600, owner, 12), Ok(semid));

    table.setval(semid, 0, 5, owner, 13).unwrap();
    table.setval(semid, 1, 1, owner, 14).unwrap();

    // Second op would underflow; first op must be rolled back completely.
    let fail_batch = [
        Sembuf {
            sem_num: 0,
            sem_op: -3,
            sem_flg: SEM_UNDO,
        },
        Sembuf {
            sem_num: 1,
            sem_op: -2,
            sem_flg: 0,
        },
    ];
    assert_eq!(
        table.semop(semid, &fail_batch, owner, 15),
        Err(IpcError::WouldBlock)
    );
    assert_eq!(table.getval(semid, 0, owner), Ok(5));
    assert_eq!(table.getval(semid, 1, owner), Ok(1));
    assert_eq!(table.undo_count(), 0);

    // Succeeding batch records SEM_UNDO and reverses on process exit.
    let ok_batch = [
        Sembuf {
            sem_num: 0,
            sem_op: -3,
            sem_flg: SEM_UNDO,
        },
        Sembuf {
            sem_num: 1,
            sem_op: 2,
            sem_flg: SEM_UNDO,
        },
    ];
    table.semop(semid, &ok_batch, owner, 16).unwrap();
    assert_eq!(table.getval(semid, 0, owner), Ok(2));
    assert_eq!(table.getval(semid, 1, owner), Ok(3));
    assert_eq!(table.getpid(semid, 0, owner), Ok(42));
    assert_eq!(table.undo_count(), 2);

    table.apply_exit_undo(42);
    assert_eq!(table.getval(semid, 0, owner), Ok(5));
    assert_eq!(table.getval(semid, 1, owner), Ok(1));
    assert_eq!(table.undo_count(), 0);

    assert_eq!(
        table.setval(semid, 0, SEMVMX + 1, owner, 17),
        Err(IpcError::RangeError)
    );
    table.setall(semid, &[10, 20], owner, 18).unwrap();
    assert_eq!(table.getall(semid, owner), Ok(alloc::vec![10, 20]));
    let ds = table.stat(semid, owner).unwrap();
    assert_eq!(
        encode_semid64_ds(&ds.perm, ds.otime, ds.ctime, 2).len(),
        104
    );
    assert_eq!(encode_seminfo(0, SEMVMX).len(), 40);
    table.remove(semid, owner).unwrap();
    assert!(table.is_empty());
}

#[test]
fn shm_attach_detach_and_deferred_rmid() {
    let mut table = ShmTable::new();
    let owner = user(1000, 10);
    let peer = user(1000, 20);
    let (id, created) = table.shmget(55, 4096, IPC_CREAT | 0o600, owner, 1).unwrap();
    assert!(created);
    assert_eq!(table.shmget(55, 4096, 0, owner, 2), Ok((id, false)));
    assert_eq!(
        table.shmget(55, 8192, 0, owner, 2),
        Err(IpcError::InvalidArgument)
    );

    table
        .record_attach(id, 0x4000_0000, false, owner, 3)
        .unwrap();
    table.record_attach(id, 0x5000_0000, true, peer, 4).unwrap();
    assert_eq!(table.mark_remove(id, owner), Ok(false));
    let ds = table.stat(id, owner).unwrap();
    assert_eq!(ds.nattch, 2);
    assert_ne!(ds.perm.mode & SHM_DEST, 0);
    assert_eq!(
        encode_shmid64_ds(
            &ds.perm, ds.size, ds.atime, ds.dtime, ds.ctime, ds.cpid, ds.lpid, ds.nattch
        )
        .len(),
        112
    );
    assert_eq!(encode_shminfo().len(), 48);

    let d1 = table.record_detach(owner.pid, 0x4000_0000, 5).unwrap();
    assert!(!d1.reclaim_backing);
    let d2 = table.record_detach(peer.pid, 0x5000_0000, 6).unwrap();
    assert!(d2.reclaim_backing);
    assert!(table.is_empty());
}

#[test]
fn table_capacity_and_codec_bounds() {
    let mut sems = SemTable::new();
    for _ in 0..MAX_SEM_SETS {
        sems.semget(IPC_PRIVATE, 1, IPC_CREAT | 0o600, root(), 0)
            .unwrap();
    }
    assert_eq!(
        sems.semget(IPC_PRIVATE, 1, IPC_CREAT | 0o600, root(), 0),
        Err(IpcError::NoSpace)
    );

    let mut shms = ShmTable::new();
    for _ in 0..MAX_SHM_SEGS {
        shms.shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0o600, root(), 0)
            .unwrap();
    }
    assert_eq!(
        shms.shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0o600, root(), 0),
        Err(IpcError::NoSpace)
    );

    let raw = [1u8, 0, 0xfe, 0xff, 0x00, 0x10];
    let sb = Sembuf::decode(&raw);
    assert_eq!(sb.sem_num, 1);
    assert_eq!(sb.sem_op, -2);
    assert_eq!(sb.encode(), raw);
    assert_eq!(SEMBUF_BYTES, 6);
}

#[test]
fn semop_multiple_sem_undo_same_sem_num_accumulates() {
    let mut table = SemTable::new();
    let owner = user(1000, 77);
    let semid = table
        .semget(IPC_PRIVATE, 1, IPC_CREAT | 0o600, owner, 1)
        .unwrap();
    table.setval(semid, 0, 10, owner, 2).unwrap();

    let batch = [
        Sembuf {
            sem_num: 0,
            sem_op: -1,
            sem_flg: SEM_UNDO,
        },
        Sembuf {
            sem_num: 0,
            sem_op: -2,
            sem_flg: SEM_UNDO,
        },
    ];
    table.semop(semid, &batch, owner, 3).unwrap();
    assert_eq!(table.getval(semid, 0, owner), Ok(7));
    assert_eq!(table.undo_count(), 1);

    // Exiting reverses both undo deltas (+3 total -> 10).
    table.apply_exit_undo(owner.pid);
    assert_eq!(table.getval(semid, 0, owner), Ok(10));
    assert_eq!(table.undo_count(), 0);
}
