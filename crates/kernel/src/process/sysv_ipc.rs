//! Thin pure-safe kernel syscall facade over `sysv_ipc` (`DAB-3684`, `DAB-3680`).

use alloc::{collections::BTreeMap, string::String, sync::Arc, vec, vec::Vec};

use elysia_lib::{
    error::{FsError, KernelError, Result},
    memory::{
        PAGE_SIZE,
        address::{UA, VA},
        proc_vm::{
            memory_map::AddressRequest,
            vmarea::{VMAPermissions, VMAreaKind, VMSharedMapping},
        },
    },
};
use sysv_ipc::{
    IpcError,
    sem::SemTable,
    shm::ShmTable,
    uapi::{
        GETALL, GETNCNT, GETPID, GETVAL, GETZCNT, IPC_INFO, IPC_RMID, IPC_SET, IPC_STAT, IpcCred,
        IpcPerm, MAX_SEM_OPS, MAX_SEM_SETS, MAX_SHM_SEGS, SEM_INFO, SEM_STAT, SEMBUF_BYTES,
        SEMID64_DS_BYTES, SEMINFO_BYTES, SETALL, SETVAL, SHM_EXEC, SHM_INFO, SHM_RDONLY, SHM_REMAP,
        SHM_RND, SHM_STAT, SHMID64_DS_BYTES, SHMINFO_BYTES, Sembuf, encode_semid64_ds,
        encode_seminfo, encode_shmid64_ds, encode_shminfo,
    },
};

use crate::{
    memory::{
        mmap::sys_munmap,
        shared_anon::SharedAnon,
        uaccess::{copy_from_user_slice, copy_to_user_slice},
    },
    sched::syscall_ctx::ProcessCtx,
    sync::SpinLock,
};

struct KernelShmState {
    table: ShmTable,
    backings: BTreeMap<i32, Arc<SharedAnon>>,
}

static SYSV_SEM: SpinLock<SemTable> = SpinLock::new(SemTable::new());
static SYSV_SHM: SpinLock<KernelShmState> = SpinLock::new(KernelShmState {
    table: ShmTable::new(),
    backings: BTreeMap::new(),
});

fn ipc_err(err: IpcError) -> KernelError {
    match err {
        IpcError::InvalidArgument => KernelError::InvalidValue,
        IpcError::NotFound => KernelError::Fs(FsError::NotFound),
        IpcError::AlreadyExists => KernelError::Fs(FsError::AlreadyExists),
        IpcError::PermissionDenied => KernelError::Fs(FsError::PermissionDenied),
        IpcError::NotPermitted => KernelError::NotPermitted,
        IpcError::NoSpace => KernelError::NoSpace,
        IpcError::WouldBlock => KernelError::TryAgain,
        IpcError::RangeError => KernelError::RangeError,
    }
}

fn caller_cred(ctx: &ProcessCtx) -> IpcCred {
    let task = ctx.shared();
    let creds = task.creds.lock_save_irq();
    IpcCred {
        uid: creds.euid().into(),
        gid: creds.egid().into(),
        pid: task.process.tgid.value() as u32,
    }
}

/// `shmget(key, size, shmflg)` (x86_64 syscall 29).
pub fn sys_shmget(ctx: &ProcessCtx, key: i32, size: usize, shmflg: i32) -> Result<usize> {
    let cred = caller_cred(ctx);
    let mut state = SYSV_SHM.lock_save_irq();
    let (id, created) = state
        .table
        .shmget(key, size, shmflg, cred, 0)
        .map_err(ipc_err)?;
    if created {
        state.backings.insert(id, Arc::new(SharedAnon::new()));
    }
    Ok(id as usize)
}

/// `shmat(shmid, shmaddr, shmflg)` (x86_64 syscall 30).
pub fn sys_shmat(ctx: &ProcessCtx, shmid: i32, shmaddr: usize, shmflg: i32) -> Result<usize> {
    let cred = caller_cred(ctx);
    let readonly = (shmflg & SHM_RDONLY) != 0;
    let (size, backing) = {
        let state = SYSV_SHM.lock_save_irq();
        let size = state
            .table
            .prepare_attach(shmid, readonly, cred)
            .map_err(ipc_err)?;
        let backing = state
            .backings
            .get(&shmid)
            .cloned()
            .ok_or(KernelError::InvalidValue)?;
        (size, backing)
    };
    let align_len = size
        .checked_add(PAGE_SIZE - 1)
        .map(|n| n & !(PAGE_SIZE - 1))
        .ok_or(KernelError::NoMemory)?;
    let permit_overlap = (shmflg & SHM_REMAP) != 0;
    let req = if shmaddr == 0 {
        AddressRequest::Any
    } else if (shmflg & SHM_RND) != 0 {
        AddressRequest::Fixed {
            address: VA::from_value(shmaddr & !(PAGE_SIZE - 1)),
            permit_overlap,
        }
    } else {
        if !shmaddr.is_multiple_of(PAGE_SIZE) {
            return Err(KernelError::InvalidValue);
        }
        AddressRequest::Fixed {
            address: VA::from_value(shmaddr),
            permit_overlap,
        }
    };
    let perms = VMAPermissions {
        read: true,
        write: !readonly,
        execute: (shmflg & SHM_EXEC) != 0,
    };
    let mapping = if readonly {
        VMSharedMapping::new(backing).deny_write()
    } else {
        VMSharedMapping::new(backing)
    };
    let proc_vm = ctx.shared().vm.shared_vm();
    let va = proc_vm.lock_save_irq().mm_mut().mmap(
        req,
        align_len,
        perms,
        VMAreaKind::SharedAnon(mapping),
        String::from("[sysv:shm]"),
    )?;
    SYSV_SHM
        .lock_save_irq()
        .table
        .record_attach(shmid, va.value(), readonly, cred, 0)
        .map_err(ipc_err)?;
    Ok(va.value())
}

/// `shmdt(shmaddr)` (x86_64 syscall 67).
pub async fn sys_shmdt(ctx: &ProcessCtx, shmaddr: usize) -> Result<usize> {
    let cred = caller_cred(ctx);
    let det = {
        let mut state = SYSV_SHM.lock_save_irq();
        let det = state
            .table
            .record_detach(cred.pid, shmaddr, 0)
            .map_err(ipc_err)?;
        if det.reclaim_backing {
            state.backings.remove(&det.shmid);
        }
        det
    };
    let align_len = det
        .size
        .checked_add(PAGE_SIZE - 1)
        .map(|n| n & !(PAGE_SIZE - 1))
        .ok_or(KernelError::NoMemory)?;
    sys_munmap(ctx, VA::from_value(shmaddr), align_len).await?;
    Ok(0)
}

/// `shmctl(shmid, cmd, buf)` (x86_64 syscall 31).
pub async fn sys_shmctl(ctx: &ProcessCtx, shmid: i32, cmd: i32, buf: UA) -> Result<usize> {
    let cred = caller_cred(ctx);
    match cmd {
        IPC_RMID => {
            let mut state = SYSV_SHM.lock_save_irq();
            let reclaim = state.table.mark_remove(shmid, cred).map_err(ipc_err)?;
            if reclaim {
                state.backings.remove(&shmid);
            }
            Ok(0)
        }
        IPC_SET => {
            let mut raw = [0u8; SHMID64_DS_BYTES];
            copy_from_user_slice(buf, &mut raw).await?;
            let (uid, gid, mode) =
                IpcPerm::decode_set_fields(&raw).ok_or(KernelError::InvalidValue)?;
            SYSV_SHM
                .lock_save_irq()
                .table
                .set_perm(shmid, uid, gid, mode, cred, 0)
                .map_err(ipc_err)?;
            Ok(0)
        }
        IPC_STAT | SHM_STAT => {
            let seg = {
                let state = SYSV_SHM.lock_save_irq();
                if cmd == IPC_STAT {
                    state.table.stat(shmid, cred)
                } else {
                    state.table.stat_by_index(shmid as usize, cred)
                }
                .map_err(ipc_err)?
            };
            let raw = encode_shmid64_ds(
                &seg.perm, seg.size, seg.atime, seg.dtime, seg.ctime, seg.cpid, seg.lpid,
                seg.nattch,
            );
            copy_to_user_slice(&raw, buf).await?;
            Ok(if cmd == SHM_STAT { seg.id as usize } else { 0 })
        }
        IPC_INFO | SHM_INFO => {
            let raw = encode_shminfo();
            copy_to_user_slice(&raw, buf).await?;
            Ok(MAX_SHM_SEGS)
        }
        _ => Err(KernelError::InvalidValue),
    }
}

/// `semget(key, nsems, semflg)` (x86_64 syscall 64).
pub fn sys_semget(ctx: &ProcessCtx, key: i32, nsems: i32, semflg: i32) -> Result<usize> {
    let cred = caller_cred(ctx);
    let id = SYSV_SEM
        .lock_save_irq()
        .semget(key, nsems, semflg, cred, 0)
        .map_err(ipc_err)?;
    Ok(id as usize)
}

/// `semop(semid, sops, nsops)` (x86_64 syscall 65).
pub async fn sys_semop(ctx: &ProcessCtx, semid: i32, sops: UA, nsops: usize) -> Result<usize> {
    sys_semtimedop(ctx, semid, sops, nsops, 0).await
}

/// `semtimedop(semid, sops, nsops, timeout)` (x86_64 syscall 220).
pub async fn sys_semtimedop(
    ctx: &ProcessCtx,
    semid: i32,
    sops: UA,
    nsops: usize,
    _timeout: usize,
) -> Result<usize> {
    if nsops == 0 || nsops > MAX_SEM_OPS {
        return Err(KernelError::InvalidValue);
    }
    let byte_len = nsops
        .checked_mul(SEMBUF_BYTES)
        .ok_or(KernelError::InvalidValue)?;
    let mut raw = vec![0u8; byte_len];
    copy_from_user_slice(sops, &mut raw).await?;
    let mut ops = Vec::with_capacity(nsops);
    for chunk in raw.chunks_exact(SEMBUF_BYTES) {
        let arr: [u8; SEMBUF_BYTES] = [chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5]];
        ops.push(Sembuf::decode(&arr));
    }
    let cred = caller_cred(ctx);
    SYSV_SEM
        .lock_save_irq()
        .semop(semid, &ops, cred, 0)
        .map_err(ipc_err)?;
    Ok(0)
}

/// `semctl(semid, semnum, cmd, arg)` (x86_64 syscall 66).
pub async fn sys_semctl(
    ctx: &ProcessCtx,
    semid: i32,
    semnum: i32,
    cmd: i32,
    arg: usize,
) -> Result<usize> {
    let cred = caller_cred(ctx);
    match cmd {
        IPC_RMID => {
            SYSV_SEM
                .lock_save_irq()
                .remove(semid, cred)
                .map_err(ipc_err)?;
            Ok(0)
        }
        IPC_SET => {
            let mut raw = [0u8; SEMID64_DS_BYTES];
            copy_from_user_slice(UA::from_value(arg), &mut raw).await?;
            let (uid, gid, mode) =
                IpcPerm::decode_set_fields(&raw).ok_or(KernelError::InvalidValue)?;
            SYSV_SEM
                .lock_save_irq()
                .set_perm(semid, uid, gid, mode, cred, 0)
                .map_err(ipc_err)?;
            Ok(0)
        }
        IPC_STAT | SEM_STAT => {
            let set = {
                let table = SYSV_SEM.lock_save_irq();
                if cmd == IPC_STAT {
                    table.stat(semid, cred)
                } else {
                    table.stat_by_index(semid as usize, cred)
                }
                .map_err(ipc_err)?
            };
            let raw = encode_semid64_ds(&set.perm, set.otime, set.ctime, set.sems.len() as u64);
            copy_to_user_slice(&raw, UA::from_value(arg)).await?;
            Ok(if cmd == SEM_STAT { set.id as usize } else { 0 })
        }
        IPC_INFO | SEM_INFO => {
            let (sets, sems) = {
                let table = SYSV_SEM.lock_save_irq();
                (table.len() as i32, table.total_sems() as i32)
            };
            let raw = encode_seminfo(sets, sems);
            copy_to_user_slice(&raw, UA::from_value(arg)).await?;
            Ok(MAX_SEM_SETS)
        }
        GETVAL => {
            let val = SYSV_SEM
                .lock_save_irq()
                .getval(semid, semnum as usize, cred)
                .map_err(ipc_err)?;
            Ok(val as usize)
        }
        SETVAL => {
            SYSV_SEM
                .lock_save_irq()
                .setval(semid, semnum as usize, arg as i32, cred, 0)
                .map_err(ipc_err)?;
            Ok(0)
        }
        GETPID => {
            let pid = SYSV_SEM
                .lock_save_irq()
                .getpid(semid, semnum as usize, cred)
                .map_err(ipc_err)?;
            Ok(pid as usize)
        }
        GETNCNT => {
            let n = SYSV_SEM
                .lock_save_irq()
                .getncnt(semid, semnum as usize, cred)
                .map_err(ipc_err)?;
            Ok(n as usize)
        }
        GETZCNT => {
            let z = SYSV_SEM
                .lock_save_irq()
                .getzcnt(semid, semnum as usize, cred)
                .map_err(ipc_err)?;
            Ok(z as usize)
        }
        GETALL => {
            let vals = SYSV_SEM
                .lock_save_irq()
                .getall(semid, cred)
                .map_err(ipc_err)?;
            let mut raw = Vec::with_capacity(vals.len() * 2);
            for v in vals {
                raw.extend_from_slice(&v.to_le_bytes());
            }
            copy_to_user_slice(&raw, UA::from_value(arg)).await?;
            Ok(0)
        }
        SETALL => {
            let nsems = SYSV_SEM
                .lock_save_irq()
                .stat(semid, cred)
                .map_err(ipc_err)?
                .sems
                .len();
            let mut raw = vec![0u8; nsems * 2];
            copy_from_user_slice(UA::from_value(arg), &mut raw).await?;
            let vals: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            SYSV_SEM
                .lock_save_irq()
                .setall(semid, &vals, cred, 0)
                .map_err(ipc_err)?;
            Ok(0)
        }
        _ => Err(KernelError::InvalidValue),
    }
}
