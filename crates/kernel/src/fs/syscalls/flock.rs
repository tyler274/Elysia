//! Advisory BSD (`flock(2)`) and POSIX/OFD (`fcntl(2)`) file-lock wiring.

use core::sync::atomic::Ordering;

use elysia_lib::{
    error::{KernelError, Result},
    fs::InodeId,
    memory::address::UA,
    sync::condvar::{CondVar, WakeupType},
    sync::once_lock::OnceLock,
};
use flock::{
    F_UNLCK, FlockAction, FlockTable, LockRequestKind, PosixLockOwner, PosixLockTable,
    PrepareLockError, RAW_FLOCK_SIZE, RawFlock, decode_flock_op, prepare_fcntl_lock,
};

use crate::{
    arch::ArchImpl,
    fs::open_file::OpenFile,
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice},
    process::{
        Task,
        fd_table::Fd,
        thread_group::signal::{InterruptResult, Interruptable},
    },
    sched::syscall_ctx::ProcessCtx,
};

static FLOCK_CV: OnceLock<CondVar<FlockTable<InodeId>, ArchImpl>, ArchImpl> = OnceLock::new();
static POSIX_CV: OnceLock<CondVar<PosixLockTable<InodeId>, ArchImpl>, ArchImpl> = OnceLock::new();

fn lock_inode_id(file: &OpenFile) -> InodeId {
    file.inode()
        .map(|i| i.id())
        .unwrap_or_else(|| InodeId::from_fsid_and_inodeid(u64::MAX - 1, file.id()))
}

fn wake_if(changed: bool) -> WakeupType {
    if changed {
        WakeupType::All
    } else {
        WakeupType::None
    }
}

pub fn release_open_file(open_file_id: u64) {
    if let Some(cv) = FLOCK_CV.get() {
        cv.update(|tbl| wake_if(tbl.release_open_file(open_file_id)));
    }
}

pub fn release_ofd_locks(open_file_id: u64) {
    if let Some(cv) = POSIX_CV.get() {
        cv.update(|tbl| wake_if(tbl.release_owner(PosixLockOwner::Ofd(open_file_id))));
    }
}

pub fn release_posix_for_file(task: &Task, file: &OpenFile) {
    if task.process.has_posix_locks.load(Ordering::Acquire)
        && let Some(cv) = POSIX_CV.get()
    {
        let owner = PosixLockOwner::Process(task.process.tgid.value().into());
        cv.update(|tbl| wake_if(tbl.release_owner_inode(owner, lock_inode_id(file))));
    }
}

pub fn release_process_locks(tgid: u64) {
    if let Some(cv) = POSIX_CV.get() {
        cv.update(|tbl| wake_if(tbl.release_owner(PosixLockOwner::Process(tgid))));
    }
}

pub async fn sys_fcntl_lock(ctx: &ProcessCtx, fd: Fd, op: u32, arg: usize) -> Result<usize> {
    let task = ctx.shared();
    let file = task
        .fd_table
        .shared()
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;
    let mut raw_buf = [0u8; RAW_FLOCK_SIZE];
    copy_from_user_slice(UA::from_value(arg), &mut raw_buf).await?;
    let (file_pos, flags) = {
        let g = file.lock().await;
        (g.1.pos, g.1.flags)
    };
    let file_size = match file.inode() {
        Some(inode) => inode.getattr().await?.size,
        None => 0,
    };
    let accmode = open_flags::extract_access_mode(flags.bits());
    let prep =
        prepare_fcntl_lock(op, raw_buf, accmode, file_pos, file_size).map_err(|e| match e {
            PrepareLockError::InvalidValue => KernelError::InvalidValue,
            PrepareLockError::Overflow => KernelError::Overflow,
            PrepareLockError::BadAccessMode => KernelError::BadFd,
        })?;
    let inode_id = lock_inode_id(&file);
    let owner = if prep.cmd.is_ofd {
        PosixLockOwner::Ofd(file.id())
    } else {
        PosixLockOwner::Process(task.process.tgid.value().into())
    };
    let cv = POSIX_CV.get_or_init(|| CondVar::new(PosixLockTable::new()));
    if prep.cmd.is_get {
        let mut reply = None;
        cv.update(|tbl| {
            reply = tbl
                .get_lock(inode_id, owner, prep.req, prep.range)
                .map(|c| c.to_raw_flock());
            WakeupType::None
        });
        let raw = reply.unwrap_or(RawFlock {
            l_type: F_UNLCK,
            ..prep.raw
        });
        copy_to_user_slice(&raw.to_le_bytes(), UA::from_value(arg)).await?;
        return Ok(0);
    }
    // Mark before acquiring so SIGKILL or concurrent close() always releases it.
    if prep.req != LockRequestKind::Unlock {
        if prep.cmd.is_ofd {
            file.mark_ofd_lock_held();
        } else {
            task.process.has_posix_locks.store(true, Ordering::Release);
        }
    }
    let mut applied = false;
    cv.update(|tbl| {
        let out = tbl.try_set_lock(inode_id, owner, prep.req, prep.range);
        applied = out.applied;
        wake_if(out.wake_waiters)
    });
    if !applied {
        if !prep.cmd.is_wait {
            return Err(KernelError::TryAgain);
        }
        let fut = cv.wait_until(|tbl| {
            tbl.try_set_lock(inode_id, owner, prep.req, prep.range)
                .applied
                .then_some(())
        });
        if matches!(fut.interruptable().await, InterruptResult::Interrupted) {
            return Err(KernelError::Interrupted);
        }
    }
    Ok(0)
}

pub async fn sys_flock(ctx: &ProcessCtx, fd: Fd, operation: i32) -> Result<usize> {
    let decoded = decode_flock_op(operation).map_err(|_| KernelError::InvalidValue)?;
    let file = ctx
        .shared()
        .fd_table
        .shared()
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;
    let (file_id, inode_id) = (file.id(), lock_inode_id(&file));
    let cv = FLOCK_CV.get_or_init(|| CondVar::new(FlockTable::new()));
    if decoded.action == FlockAction::Unlock {
        file.clear_flock_held();
        cv.update(|tbl| wake_if(tbl.unlock(inode_id, file_id)));
        return Ok(0);
    }
    let want_ex = decoded.action == FlockAction::Exclusive;
    let mut acquired = false;
    cv.update(|tbl| {
        let out = tbl.try_acquire(inode_id, file_id, want_ex);
        acquired = out.acquired;
        wake_if(out.wake_waiters)
    });
    if !acquired {
        if decoded.nonblock {
            return Err(KernelError::TryAgain);
        }
        let fut = cv.wait_until(|tbl| {
            tbl.try_acquire(inode_id, file_id, want_ex)
                .acquired
                .then_some(())
        });
        if matches!(fut.interruptable().await, InterruptResult::Interrupted) {
            return Err(KernelError::Interrupted);
        }
    }
    file.mark_flock_held();
    Ok(0)
}
