use crate::drivers::timer::{Instant, now};
use crate::memory::uaccess::{copy_from_user, copy_to_user};
use crate::process::thread_group::signal::SigId;
use crate::process::{ITimer, Task, Tid, find_task_by_tid};
use crate::sched::syscall_ctx::ProcessCtx;
use alloc::boxed::Box;
use core::time::Duration;
use elysia_lib::error::{KernelError, Result};
use elysia_lib::memory::address::TUA;
use itimer::*;

#[derive(Copy, Clone, Debug, Default, elysia_lib::pod::Pod)]
#[pod(crate = elysia_lib)]
#[repr(C)]
pub struct TimeVal {
    pub tv_sec: i64,
    pub tv_usec: i64,
}
impl TimeVal {
    pub fn from_duration(d: Duration) -> Self {
        let (tv_sec, tv_usec) = duration_to_timeval(d);
        Self { tv_sec, tv_usec }
    }
    pub fn to_duration(self) -> Result<Duration> {
        timeval_to_duration(self.tv_sec, self.tv_usec).map_err(|_| KernelError::InvalidValue)
    }
}
impl From<Duration> for TimeVal {
    fn from(d: Duration) -> Self {
        Self::from_duration(d)
    }
}
crate::impl_user_copyable_pod!(TimeVal);

#[derive(Copy, Clone, Default, elysia_lib::pod::Pod)]
#[pod(crate = elysia_lib)]
#[repr(C)]
pub struct ITimerVal {
    it_interval: TimeVal,
    it_value: TimeVal,
}
impl ITimerVal {
    fn is_disabled(&self) -> bool {
        is_disabled(self.it_value.tv_sec, self.it_value.tv_usec)
    }
    fn is_oneshot(&self) -> bool {
        is_oneshot(self.it_interval.tv_sec, self.it_interval.tv_usec)
    }
}
crate::impl_user_copyable_pod!(ITimerVal);

fn sched_timer(tid: Tid, id: u64, cb: fn(Tid, u64) -> Option<Instant>, when: Instant) {
    crate::drivers::timer::SYS_TIMER
        .get()
        .unwrap()
        .schedule_timer(tid, id, Box::new(cb), when);
}
fn unsched_timer(tid: Tid, id: u64) {
    crate::drivers::timer::SYS_TIMER
        .get()
        .unwrap()
        .remove_scheduled_timer(tid, id);
}

pub fn itimer_irq_handler(tid: Tid, id: u64) -> Option<Instant> {
    let (namespace, ty) = parse_timer_id(id);
    if namespace != TimerNamespace::ITimer {
        return None;
    }
    let ty = ITimerType::try_from(ty as i32).ok()?;
    let task = find_task_by_tid(tid)?;
    match ty {
        ITimerType::Real => {
            let mut timers = task.i_timers.lock_save_irq();
            let timer = timers.real.as_mut()?;
            task.process.deliver_signal(SigId::SIGALRM);
            if let Some(interval) = timer.interval {
                let now_inst = now().unwrap();
                let mut next = timer.next + interval;
                if next <= now_inst {
                    next = now_inst + interval;
                }
                timer.next = next;
                Some(next)
            } else {
                timers.real = None;
                None
            }
        }
        _ => unimplemented!(),
    }
}

async fn getitimer(current_task: &Task, which: ITimerType) -> Result<ITimerVal> {
    let now = match which {
        ITimerType::Real => now().unwrap(),
        _ => unimplemented!(),
    };
    Ok(current_task
        .i_timers
        .lock_save_irq()
        .real
        .map(|t| ITimerVal {
            it_interval: TimeVal::from_duration(t.interval.unwrap_or_default()),
            it_value: TimeVal::from_duration(t.next - now),
        })
        .unwrap_or_default())
}

/// <https://man7.org/linux/man-pages/man2/getitimer.2.html>
pub async fn sys_getitimer(
    ctx: &ProcessCtx,
    which: i32,
    curr_value: TUA<ITimerVal>,
) -> Result<usize> {
    let timer_type = ITimerType::try_from(which).map_err(|_| KernelError::InvalidValue)?;
    copy_to_user(curr_value, getitimer(ctx.shared(), timer_type).await?).await?;
    Ok(0)
}

fn set_real_itimer(
    task: &Task,
    interval: Option<Duration>,
    next: Option<Instant>,
) -> Option<ITimer> {
    let id = make_timer_id(TimerNamespace::ITimer, ITimerType::Real as u32);
    let mut timers = task.i_timers.lock_save_irq();
    let prev = timers.real.take();
    if prev.is_some() {
        unsched_timer(task.tid(), id);
    }
    if let Some(next) = next {
        timers.real = Some(ITimer { interval, next });
        sched_timer(task.tid(), id, itimer_irq_handler, next);
    }
    prev
}

/// <https://man7.org/linux/man-pages/man2/setitimer.2.html>
pub async fn sys_setitimer(
    ctx: &ProcessCtx,
    which: i32,
    new_value: TUA<ITimerVal>,
    old_value: TUA<ITimerVal>,
) -> Result<usize> {
    let timer_type = ITimerType::try_from(which).map_err(|_| KernelError::InvalidValue)?;
    if !old_value.is_null() {
        copy_to_user(old_value, getitimer(ctx.shared(), timer_type).await?).await?;
    }
    match timer_type {
        ITimerType::Real => {
            let t = copy_from_user(new_value).await?;
            let interval = (!t.is_oneshot())
                .then(|| t.it_interval.to_duration())
                .transpose()?;
            let next = (!t.is_disabled())
                .then(|| t.it_value.to_duration())
                .transpose()?
                .map(|d| now().unwrap() + d);
            set_real_itimer(ctx.shared(), interval, next);
        }
        _ => unimplemented!(),
    }
    Ok(0)
}

/// <https://man7.org/linux/man-pages/man2/alarm.2.html>
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub async fn sys_alarm(ctx: &ProcessCtx, seconds: u32) -> Result<usize> {
    let now_inst = now().unwrap();
    let next = (seconds != 0).then(|| now_inst + Duration::from_secs(seconds as u64));
    let prev = set_real_itimer(ctx.shared(), None, next);
    Ok(prev
        .map(|t| alarm_remaining_secs(t.next - now_inst))
        .unwrap_or(0) as usize)
}

#[cfg(target_arch = "x86_64")]
mod posix_api {
    use super::*;
    use crate::drivers::timer::uptime;
    use crate::memory::uaccess::{copy_from_user_slice, copy_to_user_slice};
    use crate::process::thread_group::signal::UserSigId;
    use elysia_lib::memory::address::UA;

    fn map_posix_err(err: PosixTimerError) -> KernelError {
        match err {
            PosixTimerError::InvalidValue => KernelError::InvalidValue,
            PosixTimerError::Again => KernelError::TryAgain,
        }
    }
    fn posix_clock_now_ns(clock: PosixTimerClock) -> u64 {
        let d = match clock {
            PosixTimerClock::Realtime => crate::clock::realtime::date(),
            PosixTimerClock::Monotonic => uptime(),
        };
        d.as_nanos().min(u64::MAX as u128) as u64
    }
    fn deliver_posix_notify(owner: &Task, notify: PosixNotify) {
        match notify {
            PosixNotify::None => {}
            PosixNotify::Signal(signo) => {
                if let Ok(sig) = SigId::try_from(UserSigId::from(signo as u64)) {
                    owner.process.deliver_signal(sig);
                }
            }
            PosixNotify::ThreadId { signo, tid } => {
                if let Ok(sig) = SigId::try_from(UserSigId::from(signo as u64))
                    && let Some(target) = find_task_by_tid(Tid(tid as u32))
                    && target.process.tgid == owner.process.tgid
                {
                    target.raise_task_signal(sig);
                }
            }
        }
    }
    fn posix_timer_irq_handler(tid: Tid, id: u64) -> Option<Instant> {
        let (namespace, tok) = parse_timer_id(id);
        if namespace != TimerNamespace::Timer {
            return None;
        }
        let (timerid, gen24) = unpack_timer_token(tok);
        let task = find_task_by_tid(tid)?;
        let out = {
            let mut timers = task.i_timers.lock_save_irq();
            let clock = timers.posix.clock_of(timerid).ok()?;
            timers
                .posix
                .fire(timerid, gen24, posix_clock_now_ns(clock))?
        };
        deliver_posix_notify(&task, out.notify);
        out.next_delay_ns
            .map(|d| now().unwrap() + Duration::from_nanos(d))
    }
    /// Linux `timer_create(2)` (`x86_64` nr=222).
    pub async fn sys_timer_create(
        ctx: &ProcessCtx,
        cid: i32,
        sev: usize,
        tid: usize,
    ) -> Result<usize> {
        let (sevp, timerid_ptr) = (UA::from_value(sev), TUA::<i32>::from_value(tid));
        if timerid_ptr.is_null() {
            return Err(KernelError::Fault);
        }
        let clock = PosixTimerClock::try_from(cid).map_err(map_posix_err)?;
        let notify = if sevp.is_null() {
            PosixNotify::Signal(SIGALRM_NUM)
        } else {
            let mut raw = [0u8; SIGEVENT_HEADER_SIZE];
            copy_from_user_slice(sevp, &mut raw).await?;
            let n = decode_sigevent(&raw).map_err(map_posix_err)?;
            if let PosixNotify::ThreadId { tid, .. } = n
                && !find_task_by_tid(Tid(tid as u32))
                    .is_some_and(|t| t.process.tgid == ctx.shared().process.tgid)
            {
                return Err(KernelError::InvalidValue);
            }
            n
        };
        let id = ctx
            .shared()
            .i_timers
            .lock_save_irq()
            .posix
            .create(clock, notify)
            .map_err(map_posix_err)?;
        if let Err(e) = copy_to_user(timerid_ptr, id).await {
            let _ = ctx.shared().i_timers.lock_save_irq().posix.delete(id);
            return Err(e);
        }
        Ok(0)
    }
    /// Linux `timer_settime(2)` (`x86_64` nr=223).
    pub async fn sys_timer_settime(
        ctx: &ProcessCtx,
        timerid: i32,
        flags: i32,
        nv: usize,
        ov: usize,
    ) -> Result<usize> {
        let (new_value, old_value) = (UA::from_value(nv), UA::from_value(ov));
        if new_value.is_null() {
            return Err(KernelError::InvalidValue);
        }
        let mut raw = [0u8; ITIMERSPEC_SIZE];
        copy_from_user_slice(new_value, &mut raw).await?;
        let spec = decode_itimerspec(&raw).map_err(map_posix_err)?;
        let task = ctx.shared();
        let out = {
            let mut timers = task.i_timers.lock_save_irq();
            let clock = timers.posix.clock_of(timerid).map_err(map_posix_err)?;
            let out = timers
                .posix
                .arm(timerid, flags, spec, posix_clock_now_ns(clock))
                .map_err(map_posix_err)?;
            let old_tok =
                pack_timer_token(timerid as u32, out.generation.wrapping_sub(1) & 0x00ff_ffff);
            unsched_timer(task.tid(), make_timer_id(TimerNamespace::Timer, old_tok));
            if let Some(delay) = out.delay_ns {
                let tok = pack_timer_token(timerid as u32, out.generation & 0x00ff_ffff);
                sched_timer(
                    task.tid(),
                    make_timer_id(TimerNamespace::Timer, tok),
                    posix_timer_irq_handler,
                    now().unwrap() + Duration::from_nanos(delay),
                );
            }
            out
        };
        if !old_value.is_null() {
            copy_to_user_slice(&encode_itimerspec(out.old_spec), old_value).await?;
        }
        Ok(0)
    }
    /// Linux `timer_gettime(2)` (`x86_64` nr=224).
    pub async fn sys_timer_gettime(
        ctx: &ProcessCtx,
        timerid: i32,
        curr_value: UA,
    ) -> Result<usize> {
        if curr_value.is_null() {
            return Err(KernelError::Fault);
        }
        let spec = {
            let timers = ctx.shared().i_timers.lock_save_irq();
            let clock = timers.posix.clock_of(timerid).map_err(map_posix_err)?;
            timers
                .posix
                .gettime(timerid, posix_clock_now_ns(clock))
                .map_err(map_posix_err)?
        };
        copy_to_user_slice(&encode_itimerspec(spec), curr_value).await?;
        Ok(0)
    }
    /// Linux `timer_getoverrun(2)` (`x86_64` nr=225).
    pub fn sys_timer_getoverrun(ctx: &ProcessCtx, timerid: i32) -> Result<usize> {
        ctx.shared()
            .i_timers
            .lock_save_irq()
            .posix
            .getoverrun(timerid)
            .map(|v| v as usize)
            .map_err(map_posix_err)
    }
    /// Linux `timer_delete(2)` (`x86_64` nr=226).
    pub fn sys_timer_delete(ctx: &ProcessCtx, timerid: i32) -> Result<usize> {
        let task = ctx.shared();
        let tok = task
            .i_timers
            .lock_save_irq()
            .posix
            .delete(timerid)
            .map_err(map_posix_err)?;
        if let Some(t) = tok {
            unsched_timer(task.tid(), make_timer_id(TimerNamespace::Timer, t));
        }
        Ok(0)
    }
}
#[cfg(target_arch = "x86_64")]
pub use posix_api::*;

/// Disarms all itimers and POSIX timers for a task, used when exiting.
pub fn cleanup_itimers(task: &Task) {
    let mut timers = task.i_timers.lock_save_irq();
    if timers.real.is_some() {
        unsched_timer(
            task.tid(),
            make_timer_id(TimerNamespace::ITimer, ITimerType::Real as u32),
        );
        timers.real = None;
    }
    for tok in timers.posix.clear_all().into_iter().flatten() {
        unsched_timer(task.tid(), make_timer_id(TimerNamespace::Timer, tok));
    }
}
