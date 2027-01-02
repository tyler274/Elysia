//! Loom DPOR checks for concurrent `SemTable` and `ShmTable` invariants.

use loom::sync::{Arc, Mutex};
use loom::thread;

use crate::sem::SemTable;
use crate::shm::ShmTable;
use crate::uapi::{IPC_CREAT, IPC_PRIVATE, IpcCred, Sembuf};

#[test]
fn loom_semop_concurrent_updates_preserve_bounds() {
    loom::model(|| {
        let cred = IpcCred {
            uid: 0,
            gid: 0,
            pid: 1,
        };
        let mut init = SemTable::new();
        let id = init
            .semget(IPC_PRIVATE, 1, IPC_CREAT | 0o600, cred, 0)
            .unwrap();
        let table = Arc::new(Mutex::new(init));

        let t1 = {
            let t = Arc::clone(&table);
            thread::spawn(move || {
                let mut g = t.lock().unwrap();
                let _ = g.semop(
                    id,
                    &[Sembuf {
                        sem_num: 0,
                        sem_op: 1,
                        sem_flg: 0,
                    }],
                    cred,
                    1,
                );
            })
        };
        let t2 = {
            let t = Arc::clone(&table);
            thread::spawn(move || {
                let mut g = t.lock().unwrap();
                let _ = g.semop(
                    id,
                    &[Sembuf {
                        sem_num: 0,
                        sem_op: 2,
                        sem_flg: 0,
                    }],
                    cred,
                    2,
                );
            })
        };
        t1.join().unwrap();
        t2.join().unwrap();
        let val = table.lock().unwrap().getval(id, 0, cred).unwrap();
        assert_eq!(val, 3);
    });
}

#[test]
fn loom_shm_deferred_rmid_reclaims_once() {
    loom::model(|| {
        let cred = IpcCred {
            uid: 0,
            gid: 0,
            pid: 1,
        };
        let mut init = ShmTable::new();
        let (id, _) = init
            .shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0o600, cred, 0)
            .unwrap();
        init.record_attach(id, 0x1000, false, cred, 0).unwrap();
        let table = Arc::new(Mutex::new(init));

        let t1 = {
            let t = Arc::clone(&table);
            thread::spawn(move || t.lock().unwrap().mark_remove(id, cred).unwrap_or(false))
        };
        let t2 = {
            let t = Arc::clone(&table);
            thread::spawn(move || {
                t.lock()
                    .unwrap()
                    .record_detach(cred.pid, 0x1000, 1)
                    .map(|d| d.reclaim_backing)
                    .unwrap_or(false)
            })
        };
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert!(r1 ^ r2);
        assert!(table.lock().unwrap().is_empty());
    });
}
