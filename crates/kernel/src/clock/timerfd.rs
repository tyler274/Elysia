//! Linux `timerfd` kernel facade backed by the pure-safe
//! `#![forbid(unsafe_code)]` crate [`timerfd`].

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::future::{Future, poll_fn};
use core::mem::size_of;
use core::pin::Pin;
use core::task::Poll;
use core::time::Duration;

use elysia_lib::error::{KernelError, Result};
use elysia_lib::fs::OpenFlags;
use elysia_lib::memory::address::{TUA, UA};
use elysia_lib::sync::waker_set::WakerSet;
use futures::FutureExt;
use timerfd::{
    TFD_CLOEXEC, TFD_NONBLOCK, TimerClock, TimerFdCore, TimerFdError, TimerSpec,
    validate_create_flags,
};

use crate::clock::realtime::{clock_set_generation, clock_was_set_since, date};
use crate::clock::{ClockId, Deadline};
use crate::drivers::timer::uptime;
use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::memory::uaccess::{copy_from_user_slice, copy_to_user, copy_to_user_slice};
use crate::process::fd_table::{Fd, FdFlags};
use crate::sched::syscall_ctx::ProcessCtx;
use crate::sync::SpinLock;
use itimer::{ITIMERSPEC_SIZE, PosixTimerSpec, decode_itimerspec, encode_itimerspec};

fn spec_to_core(spec: PosixTimerSpec) -> TimerSpec {
    TimerSpec {
        interval: Duration::from_nanos(spec.interval_ns),
        value: Duration::from_nanos(spec.value_ns),
    }
}

fn core_to_spec(spec: TimerSpec) -> PosixTimerSpec {
    PosixTimerSpec {
        interval_ns: spec.interval.as_nanos().min(u64::MAX as u128) as u64,
        value_ns: spec.value.as_nanos().min(u64::MAX as u128) as u64,
    }
}

fn clock_from_id(id: ClockId) -> Result<TimerClock> {
    match itimer::PosixTimerClock::from_clock_id(id) {
        Some(itimer::PosixTimerClock::Realtime) => Ok(TimerClock::Realtime),
        Some(itimer::PosixTimerClock::Monotonic) => Ok(TimerClock::Monotonic),
        None => Err(KernelError::InvalidValue),
    }
}

fn clock_now(clock: TimerClock) -> Duration {
    match clock {
        TimerClock::Realtime => date(),
        TimerClock::Monotonic => uptime(),
    }
}

fn clock_deadline(clock: TimerClock, target: Duration) -> Deadline {
    match clock {
        TimerClock::Realtime => Deadline::Realtime(target),
        TimerClock::Monotonic => Deadline::Monotonic(target),
    }
}

fn map_err(err: TimerFdError) -> KernelError {
    match err {
        TimerFdError::InvalidValue => KernelError::InvalidValue,
        TimerFdError::Cancelled => KernelError::Cancelled,
    }
}

struct TimerFdState {
    core: TimerFdCore,
    wakers: WakerSet,
}

struct TimerFdInner {
    state: SpinLock<TimerFdState>,
}

struct ConfigWaitRegistration {
    inner: Arc<TimerFdInner>,
    token: Option<u64>,
}

impl Drop for ConfigWaitRegistration {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.inner.state.lock_save_irq().wakers.remove(token);
        }
    }
}

async fn wait_config_change(inner: Arc<TimerFdInner>, seen_gen: u64) {
    let mut reg = ConfigWaitRegistration {
        inner: inner.clone(),
        token: None,
    };

    poll_fn(|cx| {
        let mut st = inner.state.lock_save_irq();
        if st.core.config_gen() != seen_gen {
            return Poll::Ready(());
        }
        if reg.token.is_none() {
            reg.token = Some(st.wakers.register(cx.waker()));
        }
        Poll::Pending
    })
    .await;
}

async fn wait_until_ready(inner: Arc<TimerFdInner>) {
    loop {
        let (ready, deadline, cancel_gen, config_gen) = {
            let mut st = inner.state.lock_save_irq();
            let now = clock_now(st.core.clock());
            let cur_gen = clock_set_generation();
            if st.core.is_ready(now, cur_gen) {
                (true, None, None, st.core.config_gen())
            } else {
                let clock = st.core.clock();
                let dl = st.core.expiration().map(|exp| clock_deadline(clock, exp));
                let cg = st.core.cancel_watch_gen();
                (false, dl, cg, st.core.config_gen())
            }
        };

        if ready {
            return;
        }

        let f_dl = async {
            if let Some(dl) = deadline {
                dl.sleep().await;
            } else {
                core::future::pending().await
            }
        };
        let f_clk = async {
            if let Some(cg) = cancel_gen {
                clock_was_set_since(cg).await;
            } else {
                core::future::pending().await
            }
        };
        let mut f_dl = core::pin::pin!(f_dl.fuse());
        let mut f_cfg = core::pin::pin!(wait_config_change(inner.clone(), config_gen).fuse());
        let mut f_clk = core::pin::pin!(f_clk.fuse());
        futures::select_biased! {
            _ = f_dl => {}
            _ = f_cfg => {}
            _ = f_clk => {}
        }
    }
}

pub struct TimerFd {
    inner: Arc<TimerFdInner>,
}

impl TimerFd {
    fn new(clock: TimerClock) -> Self {
        Self {
            inner: Arc::new(TimerFdInner {
                state: SpinLock::new(TimerFdState {
                    core: TimerFdCore::new(clock, clock_set_generation()),
                    wakers: WakerSet::new(),
                }),
            }),
        }
    }

    pub fn settime(&self, flags: i32, new_spec: PosixTimerSpec) -> Result<PosixTimerSpec> {
        let mut st = self.inner.state.lock_save_irq();
        let now = clock_now(st.core.clock());
        let old = st
            .core
            .settime(flags, spec_to_core(new_spec), now, clock_set_generation())
            .map_err(map_err)?;
        st.wakers.wake_all();
        Ok(core_to_spec(old))
    }

    pub fn gettime(&self) -> PosixTimerSpec {
        let st = self.inner.state.lock_save_irq();
        core_to_spec(st.core.current_spec(clock_now(st.core.clock())))
    }

    async fn read_impl(&self, buf: UA, count: usize, nonblock: bool) -> Result<usize> {
        if count < size_of::<u64>() {
            return Err(KernelError::InvalidValue);
        }

        loop {
            let result = {
                let mut st = self.inner.state.lock_save_irq();
                let now = clock_now(st.core.clock());
                st.core
                    .take_expirations(now, clock_set_generation())
                    .map_err(map_err)
            };
            match result {
                Err(e) => return Err(e),
                Ok(expirations) if expirations > 0 => {
                    copy_to_user(buf.cast::<u64>(), expirations).await?;
                    return Ok(size_of::<u64>());
                }
                Ok(_) => {
                    if nonblock {
                        return Err(KernelError::TryAgain);
                    }
                    wait_until_ready(self.inner.clone()).await;
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl FileOps for TimerFd {
    async fn read(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        self.read_impl(buf, count, ctx.flags.contains(OpenFlags::O_NONBLOCK))
            .await
    }

    async fn readat(&mut self, buf: UA, count: usize, _offset: u64) -> Result<usize> {
        self.read_impl(buf, count, false).await
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            wait_until_ready(inner).await;
            Ok(())
        })
    }

    fn as_timerfd(&mut self) -> Option<&mut TimerFd> {
        Some(self)
    }
}

pub async fn sys_timerfd_create(ctx: &ProcessCtx, clockid: i32, flags: i32) -> Result<usize> {
    if !validate_create_flags(flags) {
        return Err(KernelError::InvalidValue);
    }
    let id = ClockId::try_from(clockid).map_err(|_| KernelError::InvalidValue)?;
    let clock = clock_from_id(id)?;

    let file_flags = if (flags & TFD_NONBLOCK) != 0 {
        OpenFlags::O_NONBLOCK
    } else {
        OpenFlags::empty()
    };
    let fd_flags = if (flags & TFD_CLOEXEC) != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };

    let file = Arc::new(OpenFile::new(Box::new(TimerFd::new(clock)), file_flags));
    let fd = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, fd_flags)?;
    Ok(fd.as_raw() as usize)
}

async fn with_timerfd<T>(
    ctx: &ProcessCtx,
    fd: Fd,
    f: impl FnOnce(&TimerFd) -> Result<T>,
) -> Result<T> {
    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;
    let (ops, _) = &mut *file.lock().await;
    f(ops.as_timerfd().ok_or(KernelError::InvalidValue)?)
}

pub async fn sys_timerfd_settime(
    ctx: &ProcessCtx,
    fd: Fd,
    flags: i32,
    new_value: TUA<u8>,
    old_value: TUA<u8>,
) -> Result<usize> {
    if new_value.is_null() {
        return Err(KernelError::Fault);
    }
    let mut raw = [0u8; ITIMERSPEC_SIZE];
    copy_from_user_slice(UA::from_value(new_value.value()), &mut raw).await?;
    let spec = decode_itimerspec(&raw).map_err(|_| KernelError::InvalidValue)?;
    let old = with_timerfd(ctx, fd, |t| t.settime(flags, spec)).await?;
    if !old_value.is_null() {
        copy_to_user_slice(&encode_itimerspec(old), UA::from_value(old_value.value())).await?;
    }
    Ok(0)
}

pub async fn sys_timerfd_gettime(ctx: &ProcessCtx, fd: Fd, curr_value: TUA<u8>) -> Result<usize> {
    if curr_value.is_null() {
        return Err(KernelError::Fault);
    }
    let spec = with_timerfd(ctx, fd, |t| Ok(t.gettime())).await?;
    copy_to_user_slice(&encode_itimerspec(spec), UA::from_value(curr_value.value())).await?;
    Ok(0)
}
