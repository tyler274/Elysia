use core::sync::atomic::Ordering;
use core::time::Duration;
use elysia_lib::{
    error::{KernelError, Result},
    memory::address::TUA,
};

use crate::clock::{ClockId, realtime::date, syscalls::itimer::TimeVal, timespec::TimeSpec};
use crate::drivers::timer::{Instant, now};
use crate::process::thread_group::wait::RUsage;
use crate::sched::syscall_ctx::ProcessCtx;
use crate::{drivers::timer::uptime, memory::uaccess::copy_to_user};
use itimer::RUsageWho;

pub async fn sys_clock_gettime(
    ctx: &ProcessCtx,
    clockid: i32,
    time_spec: TUA<TimeSpec>,
) -> Result<usize> {
    let time = match ClockId::try_from(clockid).map_err(|_| KernelError::InvalidValue)? {
        ClockId::Realtime | ClockId::RealtimeCoarse | ClockId::RealtimeAlarm | ClockId::Tai => {
            date()
        }
        ClockId::Monotonic
        | ClockId::MonotonicRaw
        | ClockId::MonotonicCoarse
        | ClockId::BootTime
        | ClockId::BootTimeAlarm => uptime(),
        ClockId::ProcessCpuTimeId => {
            let task = ctx.shared();
            let total_time = task.process.stime.load(Ordering::Relaxed) as u64
                + task.process.utime.load(Ordering::Relaxed) as u64;
            let last_update = Instant::from_user_normalized(
                task.process.last_account.load(Ordering::Relaxed) as u64,
            );
            let now = now().unwrap();
            let delta = now - last_update;
            Duration::from(Instant::from_user_normalized(total_time)) + delta
        }
        ClockId::ThreadCpuTimeId => {
            let task = ctx.shared();
            let total_time = task.stime.load(Ordering::Relaxed) as u64
                + task.utime.load(Ordering::Relaxed) as u64;
            let last_update =
                Instant::from_user_normalized(task.last_account.load(Ordering::Relaxed) as u64);
            let now = now().unwrap();
            let delta = now - last_update;
            Duration::from(Instant::from_user_normalized(total_time)) + delta
        }
    };

    copy_to_user(time_spec, time.into()).await?;

    Ok(0)
}

pub async fn sys_clock_getres(clockid: i32, res: TUA<TimeSpec>) -> Result<usize> {
    let _ = ClockId::try_from(clockid).map_err(|_| KernelError::InvalidValue)?;
    if !res.is_null() {
        let freq = now().map(|t| t.freq()).unwrap_or(1_000_000_000).max(1);
        let res_ns = (1_000_000_000u64 / freq).max(1);
        copy_to_user(
            res,
            TimeSpec {
                tv_sec: 0,
                tv_nsec: res_ns,
            },
        )
        .await?;
    }
    Ok(0)
}

/// Linux `time(2)` (`SYS_time`, x86_64 nr=201): returns realtime epoch seconds
/// and optionally stores the `i64` `time_t` at `tloc`.
#[cfg(target_arch = "x86_64")]
pub async fn sys_time(tloc: TUA<i64>) -> Result<usize> {
    let secs = i64::try_from(date().as_secs()).map_err(|_| KernelError::Overflow)?;
    if !tloc.is_null() {
        copy_to_user(tloc, secs).await?;
    }
    Ok(secs as usize)
}

fn ticks_to_kernel_timeval(ticks: usize) -> TimeVal {
    TimeVal::from_duration(Duration::from(Instant::from_user_normalized(ticks as u64)))
}

/// Linux `getrusage(2)` (`SYS_getrusage`, x86_64 nr=98, aarch64 nr=165).
pub async fn sys_getrusage(ctx: &ProcessCtx, who: i32, usage: TUA<RUsage>) -> Result<usize> {
    let selector = RUsageWho::try_from(who).map_err(|_| KernelError::InvalidValue)?;
    if usage.is_null() {
        return Err(KernelError::Fault);
    }
    let task = ctx.shared();
    let (utime_ticks, stime_ticks) = match selector {
        RUsageWho::SelfProcess => (
            task.process.utime.load(Ordering::Relaxed),
            task.process.stime.load(Ordering::Relaxed),
        ),
        RUsageWho::Children => {
            let children = task.process.children.lock_save_irq();
            let mut ut = 0usize;
            let mut st = 0usize;
            for child in children.values() {
                ut = ut.saturating_add(child.utime.load(Ordering::Relaxed));
                st = st.saturating_add(child.stime.load(Ordering::Relaxed));
            }
            (ut, st)
        }
        RUsageWho::Thread => (
            task.utime.load(Ordering::Relaxed),
            task.stime.load(Ordering::Relaxed),
        ),
    };
    let rusage = RUsage {
        ru_utime: ticks_to_kernel_timeval(utime_ticks),
        ru_stime: ticks_to_kernel_timeval(stime_ticks),
        ..RUsage::default()
    };
    copy_to_user(usage, rusage).await?;
    Ok(0)
}
