use elysia_lib::error::{KernelError, Result};

use crate::sched::syscall_ctx::ProcessCtx;
use core::convert::Infallible;

use super::Pgid;
use crate::process::{Tid, find_task_by_tid};

/// Userspace `pid_t` type.
pub type PidT = i32;

pub fn sys_getpid(ctx: &ProcessCtx) -> core::result::Result<usize, Infallible> {
    let task = ctx.shared();
    let g = task.process.tgid.value();
    let pid = match task.pid_ns.lock_save_irq().as_ref() {
        Some(ns) => ns.lock_save_irq().lookup_pid(g).unwrap_or(g),
        None => g,
    };
    Ok(pid as _)
}

pub fn sys_getppid(ctx: &ProcessCtx) -> core::result::Result<usize, Infallible> {
    let task = ctx.shared();
    let parent_tgid = task
        .process
        .parent
        .lock_save_irq()
        .as_ref()
        .and_then(|x| x.upgrade())
        .map(|x| x.tgid.value())
        .unwrap_or(0);
    let ppid = if parent_tgid == 0 {
        0
    } else {
        match task.pid_ns.lock_save_irq().as_ref() {
            Some(ns) => ns.lock_save_irq().lookup_ppid(parent_tgid),
            None => parent_tgid,
        }
    };
    Ok(ppid as _)
}

pub fn sys_getpgid(ctx: &ProcessCtx, pid: PidT) -> Result<usize> {
    let pgid = if pid == 0 {
        *ctx.shared().process.pgid.lock_save_irq()
    } else if let Some(task) = find_task_by_tid(Tid::from_pid_t(pid)) {
        *task.process.pgid.lock_save_irq()
    } else {
        return Err(KernelError::NoProcess);
    };

    Ok(pgid.value() as _)
}

pub fn sys_setpgid(ctx: &ProcessCtx, pid: PidT, pgid: Pgid) -> Result<usize> {
    if pid == 0 {
        *ctx.shared().process.pgid.lock_save_irq() = pgid;
    } else if let Some(task) = find_task_by_tid(Tid::from_pid_t(pid)) {
        *task.process.pgid.lock_save_irq() = pgid;
    } else {
        return Err(KernelError::NoProcess);
    };

    Ok(0)
}
