use crate::{
    process::{
        Task, Tid,
        thread_group::{Pgid, TG_LIST, Tgid, ThreadGroup, pid::PidT},
    },
    sched::syscall_ctx::ProcessCtx,
};

use super::{SigId, uaccess::UserSigId};
use alloc::vec::Vec;
use elysia_lib::error::{KernelError, Result};
use elysia_lib::proc::{caps::CapabilitiesFlags, signal::*};

fn task_sender(t: &Task) -> SignalSender {
    let pg = t.process.pgid.lock_save_irq().value();
    let sd = t.process.sid.lock_save_irq().value();
    let c = t.creds.lock_save_irq();
    let cap = c.caps().is_capable(CapabilitiesFlags::CAP_KILL);
    SignalSender::new(
        t.process.tgid.value(),
        pg,
        sd,
        c.uid().into(),
        c.euid().into(),
        cap,
    )
}

fn task_target(tg: &ThreadGroup, rep: &Task) -> SignalTarget {
    let pg = tg.pgid.lock_save_irq().value();
    let sd = tg.sid.lock_save_irq().value();
    let c = rep.creds.lock_save_irq();
    SignalTarget::new(tg.tgid.value(), pg, sd, c.uid().into(), c.suid().into())
}

pub fn sys_kill(ctx: &ProcessCtx, pid: PidT, signal: UserSigId) -> Result<usize> {
    let current_task = ctx.shared();
    let self_tgid = current_task.process.tgid.value();
    if pid != self_tgid as PidT {
        crate::process::capsicum::check_global(&current_task.process)?;
    }
    let sig_num = validate_kill_sig(signal.raw()).map_err(|_| KernelError::InvalidValue)?;
    let deliver_sig = (sig_num != 0)
        .then(|| SigId::try_from(signal).ok())
        .flatten();
    if pid == self_tgid as PidT {
        if let Some(sig) = deliver_sig {
            current_task.process.deliver_signal(sig);
        }
        return Ok(0);
    }
    let sender = task_sender(current_task);
    let groups: Vec<_> = if pid > 0 {
        ThreadGroup::get(Tgid(pid as _)).into_iter().collect()
    } else {
        TG_LIST
            .lock_save_irq()
            .values()
            .filter_map(|w| w.upgrade())
            .collect()
    };
    let (mut matched, mut permitted) = (0usize, 0usize);
    for tg in groups {
        let Some(rep) = tg.tasks.lock_save_irq().values().find_map(|w| w.upgrade()) else {
            continue;
        };
        let target = task_target(&tg, &rep);
        if !kill_target_matches(pid, sender, target) {
            continue;
        }
        matched += 1;
        if can_signal_target(sig_num, sender, target) {
            permitted += 1;
            if let Some(sig) = deliver_sig {
                tg.deliver_signal(sig);
            }
        }
    }
    match classify_kill_outcome(matched, permitted) {
        KillOutcome::Ok => Ok(0),
        KillOutcome::NotPermitted => Err(KernelError::NotPermitted),
        KillOutcome::NoProcess => Err(KernelError::NoProcess),
    }
}

pub fn sys_tkill(ctx: &ProcessCtx, tid: PidT, signal: UserSigId) -> Result<usize> {
    let target_tid = Tid(tid as _);
    let current_task = ctx.shared();
    let signal: SigId = signal.try_into()?;
    if current_task.tid == target_tid {
        current_task.pending_signals.insert(signal.into());
        current_task.notify_signal_waiters();
    } else {
        let task = current_task
            .process
            .tasks
            .lock_save_irq()
            .get(&target_tid)
            .and_then(|t| t.upgrade())
            .ok_or(KernelError::NoProcess)?;
        task.pending_signals.insert(signal.into());
        task.notify_signal_waiters();
        crate::sched::waker::create_waker(task).wake();
    }
    Ok(0)
}

pub fn sys_tgkill(ctx: &ProcessCtx, tgid: PidT, tid: PidT, signal: UserSigId) -> Result<usize> {
    if tgid <= 0 || tid <= 0 {
        return Err(KernelError::InvalidValue);
    }
    let current_task = ctx.shared();
    if tgid as u32 != current_task.process.tgid.value() {
        crate::process::capsicum::check_global(&current_task.process)?;
    }
    let target_tg = ThreadGroup::get(Tgid(tgid as _)).ok_or(KernelError::NoProcess)?;
    let task = target_tg
        .tasks
        .lock_save_irq()
        .get(&Tid(tid as _))
        .and_then(|t| t.upgrade())
        .ok_or(KernelError::NoProcess)?;
    if !can_signal_target(
        signal.raw(),
        task_sender(current_task),
        task_target(&target_tg, &task),
    ) {
        return Err(KernelError::NotPermitted);
    }
    if signal.raw() == 0 {
        return Ok(0);
    }
    let sig: SigId = signal.try_into()?;
    task.pending_signals.insert(sig.into());
    task.notify_signal_waiters();
    if task.tid != current_task.tid {
        crate::sched::waker::create_waker(task).wake();
    }
    Ok(0)
}

pub fn send_signal_to_pg(pgid: Pgid, signal: SigId) {
    for tg_weak in TG_LIST.lock_save_irq().values() {
        if let Some(tg) = tg_weak.upgrade()
            && *tg.pgid.lock_save_irq() == pgid
        {
            tg.deliver_signal(signal);
        }
    }
}

/// Linux `pause(2)` (x86_64 nr=34): sleep until an unmasked signal becomes
/// pending, then return `-EINTR`.
#[cfg_attr(target_arch = "aarch64", expect(dead_code))]
pub async fn sys_pause(ctx: &ProcessCtx) -> Result<usize> {
    let blocked = ctx.shared().sig_mask.load();
    let task = crate::sched::current_work();
    super::signalfd::SignalFdWait::new(task, blocked).await;
    Err(KernelError::Interrupted)
}

/// Linux `rt_sigqueueinfo(2)` (x86_64 nr=129, arm64/riscv64 nr=138): validate
/// 128-byte `siginfo_t` header and permissions, then deliver queued signal to
/// thread group `tgid` (accepting probe `sig == 0`).
pub async fn sys_rt_sigqueueinfo(
    ctx: &ProcessCtx,
    tgid: PidT,
    signal: UserSigId,
    uinfo: elysia_lib::memory::address::UA,
) -> Result<usize> {
    if tgid <= 0 {
        return Err(KernelError::InvalidValue);
    }
    let current_task = ctx.shared();
    let self_tgid = current_task.process.tgid.value();
    if tgid as u32 != self_tgid {
        crate::process::capsicum::check_global(&current_task.process)?;
    }
    let sig_num = validate_kill_sig(signal.raw()).map_err(|_| KernelError::InvalidValue)?;
    let mut info_buf = [0u8; SIGINFO_MAX_SIZE];
    crate::memory::uaccess::copy_from_user_slice(uinfo, &mut info_buf).await?;
    validate_rt_sigqueueinfo_bytes(sig_num, tgid as u32, self_tgid, &info_buf).map_err(
        |e| match e {
            SigQueueError::InvalidValue => KernelError::InvalidValue,
            SigQueueError::NotPermitted => KernelError::NotPermitted,
        },
    )?;
    let target_tg = ThreadGroup::get(Tgid(tgid as _)).ok_or(KernelError::NoProcess)?;
    let rep = target_tg
        .tasks
        .lock_save_irq()
        .values()
        .find_map(|w| w.upgrade())
        .ok_or(KernelError::NoProcess)?;
    if !can_signal_target(
        sig_num,
        task_sender(current_task),
        task_target(&target_tg, &rep),
    ) {
        return Err(KernelError::NotPermitted);
    }
    if sig_num == 0 {
        return Ok(0);
    }
    let sig: SigId = signal.try_into()?;
    target_tg.deliver_signal(sig);
    Ok(0)
}

/// Linux `rt_tgsigqueueinfo(2)` (x86_64 nr=297): validate target thread and
/// deliver queued signal (accepting probe `sig == 0`).
pub fn sys_rt_tgsigqueueinfo(
    ctx: &ProcessCtx,
    tgid: PidT,
    tid: PidT,
    signal: UserSigId,
    _uinfo: elysia_lib::memory::address::UA,
) -> Result<usize> {
    sys_tgkill(ctx, tgid, tid, signal)
}
