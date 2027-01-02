//! Unconstrained (zero `kani::assume`) Kani harnesses for `elysia-sysv-ipc`.

use crate::sem::SemTable;
use crate::shm::ShmTable;
use crate::uapi::{IPC_CREAT, IPC_PRIVATE, IpcCred, IpcPerm, SEMBUF_BYTES, SEMVMX, Sembuf};

#[kani::proof]
fn kani_sembuf_wire_roundtrip() {
    let raw: [u8; SEMBUF_BYTES] = kani::any();
    let decoded = Sembuf::decode(&raw);
    assert_eq!(decoded.encode(), raw);
}

#[kani::proof]
fn kani_ipc_perm_root_always_allowed() {
    let key: i32 = kani::any();
    let mode: u16 = kani::any();
    let owner = IpcCred {
        uid: kani::any(),
        gid: kani::any(),
        pid: kani::any(),
    };
    let root = IpcCred {
        uid: 0,
        gid: 0,
        pid: 1,
    };
    let perm = IpcPerm::new(key, owner, mode, 1);
    assert!(perm.can_admin(root));
    assert!(perm.check_access(root, true, true));
}

#[kani::proof]
fn kani_semget_rejects_invalid_nsems() {
    let mut table = SemTable::new();
    let cred = IpcCred {
        uid: 1000,
        gid: 1000,
        pid: 10,
    };
    let nsems: i32 = kani::any();
    if nsems <= 0 || nsems > 64 {
        assert!(
            table
                .semget(IPC_PRIVATE, nsems, IPC_CREAT | 0o600, cred, 0)
                .is_err()
        );
    }
}

#[kani::proof]
fn kani_sem_table_id_nonnegative() {
    let mut table = SemTable::new();
    let cred = IpcCred {
        uid: 0,
        gid: 0,
        pid: 1,
    };
    if let Ok(id) = table.semget(IPC_PRIVATE, 1, IPC_CREAT | 0o600, cred, 0) {
        assert!(id > 0);
        if let Ok(v) = table.getval(id, 0, cred) {
            assert!((0..=SEMVMX).contains(&v));
        }
    }
}

#[kani::proof]
fn kani_shm_deferred_rmid_never_underflows() {
    let mut table = ShmTable::new();
    let cred = IpcCred {
        uid: 0,
        gid: 0,
        pid: 1,
    };
    let size: usize = kani::any();
    if let Ok((id, true)) = table.shmget(IPC_PRIVATE, size, IPC_CREAT | 0o600, cred, 0) {
        assert!(id > 0);
        assert!(table.record_attach(id, 0x1000, false, cred, 0).is_ok());
        assert_eq!(table.mark_remove(id, cred), Ok(false));
        let det = table.record_detach(cred.pid, 0x1000, 1).unwrap();
        assert!(det.reclaim_backing);
        assert!(table.is_empty());
    }
}
