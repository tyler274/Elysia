use super::{InterruptResult, Interruptable, SigId, SigSet};
use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::memory::uaccess::{copy_from_user, copy_to_user};
use crate::process::fd_table::{Fd, FdFlags};
use crate::sched::{current_work, sched_task::Work, syscall_ctx::ProcessCtx};
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use elysia_lib::error::{KernelError, Result};
use elysia_lib::fs::OpenFlags;
use elysia_lib::memory::address::{TUA, UA};

// Structure returned by read(2) on a signalfd
#[repr(C)]
#[derive(Clone, Copy, elysia_lib::pod::Pod)]
#[pod(crate = elysia_lib)]
pub struct SignalfdSiginfo {
    pub ssi_signo: u32,
    pub ssi_errno: i32,
    pub ssi_code: i32,
    pub ssi_pid: u32,
    pub ssi_uid: u32,
    pub ssi_fd: i32,
    pub ssi_tid: u32,
    pub ssi_band: u32,
    pub ssi_overrun: u32,
    pub ssi_trapno: u32,
    pub ssi_status: i32,
    pub ssi_int: i32,
    pub ssi_ptr: u64,
    pub ssi_utime: u64,
    pub ssi_stime: u64,
    pub ssi_addr: u64,
    pub pad: [u8; 48],
}

impl Default for SignalfdSiginfo {
    fn default() -> Self {
        Self {
            ssi_signo: 0,
            ssi_errno: 0,
            ssi_code: 0,
            ssi_pid: 0,
            ssi_uid: 0,
            ssi_fd: 0,
            ssi_tid: 0,
            ssi_band: 0,
            ssi_overrun: 0,
            ssi_trapno: 0,
            ssi_status: 0,
            ssi_int: 0,
            ssi_ptr: 0,
            ssi_utime: 0,
            ssi_stime: 0,
            ssi_addr: 0,
            pad: [0; 48],
        }
    }
}

crate::impl_user_copyable_pod!(SignalfdSiginfo);

pub struct SignalFd {
    mask: SigSet,
}

impl SignalFd {
    pub fn new(mask: SigSet) -> Self {
        Self {
            mask: sanitize_mask(mask),
        }
    }

    pub fn set_mask(&mut self, mask: SigSet) {
        self.mask = sanitize_mask(mask);
    }

    fn blocked_mask(&self) -> SigSet {
        SigSet::from_bits_truncate(!self.mask.bits())
    }

    fn take_pending_signal_for(task: &Work, blocked: SigSet) -> Option<SigId> {
        task.pending_signals.take_signal(blocked).or_else(|| {
            task.process
                .pending_signals
                .lock_save_irq()
                .take_signal(blocked)
        })
    }

    fn take_pending_signal(&self) -> Option<SigId> {
        Self::take_pending_signal_for(&current_work(), self.blocked_mask())
    }

    fn has_pending_signal_for(task: &Work, blocked: SigSet) -> bool {
        task.pending_signals.peek_signal(blocked).is_some()
            || task
                .process
                .pending_signals
                .lock_save_irq()
                .peek_signal(blocked)
                .is_some()
    }

    async fn wait_for_pending_signal(&self) {
        SignalFdWait::new(current_work(), self.blocked_mask()).await;
    }

    async fn read_impl(&mut self, buf: UA, count: usize, nonblock: bool) -> Result<usize> {
        let siginfo_size = core::mem::size_of::<SignalfdSiginfo>();
        if count < siginfo_size {
            return Err(KernelError::InvalidValue);
        }

        let mut bytes_read = 0;
        let mut ptr = buf;

        loop {
            if let Some(sig) = self.take_pending_signal() {
                let info = SignalfdSiginfo {
                    ssi_signo: sig.user_id() as u32,
                    ..Default::default()
                };

                let sig_tua = ptr.cast();
                copy_to_user(sig_tua, info).await?;

                ptr = ptr.add_bytes(siginfo_size);
                bytes_read += siginfo_size;

                if bytes_read + siginfo_size > count {
                    break;
                }
            } else if bytes_read > 0 {
                break;
            } else if nonblock {
                return Err(KernelError::TryAgain);
            } else if matches!(
                self.wait_for_pending_signal().interruptable().await,
                InterruptResult::Interrupted
            ) {
                return Err(KernelError::Interrupted);
            }
        }

        Ok(bytes_read)
    }
}

fn sanitize_mask(mut mask: SigSet) -> SigSet {
    mask.remove(SigSet::UNMASKABLE_SIGNALS);
    mask
}

pub(super) struct SignalFdWait {
    task: Arc<Work>,
    blocked: SigSet,
    token: Option<u64>,
}

impl SignalFdWait {
    pub(super) fn new(task: Arc<Work>, blocked: SigSet) -> Self {
        Self {
            task,
            blocked,
            token: None,
        }
    }
}

impl Drop for SignalFdWait {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.task.signal_notifier.lock_save_irq().remove(token);
        }
    }
}

impl Future for SignalFdWait {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut notifier = this.task.signal_notifier.lock_save_irq();

        if SignalFd::has_pending_signal_for(&this.task, this.blocked) {
            if let Some(token) = this.token.take() {
                notifier.remove(token);
            }
            return Poll::Ready(());
        }

        if let Some(token) = this.token.take() {
            notifier.remove(token);
        }
        this.token = Some(notifier.register(cx.waker()));

        Poll::Pending
    }
}

#[async_trait::async_trait]
impl FileOps for SignalFd {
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
        let mask = self.mask;
        Box::pin(async move {
            let signalfd = SignalFd { mask };
            signalfd.wait_for_pending_signal().await;
            Ok(())
        })
    }

    fn as_signalfd(&mut self) -> Option<&mut SignalFd> {
        Some(self)
    }
}

pub async fn sys_signalfd4(
    ctx: &ProcessCtx,
    fd: i32,
    user_mask: TUA<SigSet>,
    sizemask: usize,
    flags: i32,
) -> Result<usize> {
    let allowed_flags = (OpenFlags::O_NONBLOCK | OpenFlags::O_CLOEXEC).bits() as i32;
    if flags & !allowed_flags != 0 {
        return Err(KernelError::InvalidValue);
    }

    if sizemask < size_of::<SigSet>() {
        return Err(KernelError::InvalidValue);
    }

    let mask = if sizemask == size_of::<SigSet>() {
        copy_from_user(user_mask).await?
    } else {
        let val: u64 = copy_from_user(TUA::from_value(user_mask.value())).await?;
        SigSet::from_bits_truncate(val)
    };
    let mask = sanitize_mask(mask);

    let file_flags = if flags & OpenFlags::O_NONBLOCK.bits() as i32 != 0 {
        OpenFlags::O_NONBLOCK
    } else {
        OpenFlags::empty()
    };
    let fd_flags = if flags & OpenFlags::O_CLOEXEC.bits() as i32 != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };

    if fd == -1 {
        let signalfd = SignalFd::new(mask);
        let file = Arc::new(OpenFile::new(Box::new(signalfd), file_flags));
        let fd = ctx.shared().alloc_fd(file, fd_flags)?;
        Ok(fd.0 as usize)
    } else {
        let fd = Fd(fd);
        let file_arc = ctx
            .shared()
            .fd_table
            .shared()
            .lock_save_irq()
            .get(fd)
            .ok_or(KernelError::BadFd)?;

        {
            let (ops, file_ctx) = &mut *file_arc.lock().await;
            let signalfd = ops.as_signalfd().ok_or(KernelError::InvalidValue)?;
            signalfd.set_mask(mask);
            if file_flags.contains(OpenFlags::O_NONBLOCK) {
                file_ctx.flags.insert(OpenFlags::O_NONBLOCK);
            }
        }

        if !fd_flags.is_empty() {
            ctx.shared()
                .fd_table
                .shared()
                .lock_save_irq()
                .add_flags(fd, fd_flags)?;
        }

        Ok(fd.0 as usize)
    }
}

fn try_take_exact_signal(task: &Work, sig_num: u32) -> Option<SigId> {
    if sig_num == 0 || sig_num > 31 {
        return None;
    }
    let sig_bit = SigSet::from_bits_truncate(1u64 << (sig_num - 1));
    let blocked = SigSet::from_bits_truncate(!sig_bit.bits());
    SignalFd::take_pending_signal_for(task, blocked)
}

struct SigTimedWaitFut {
    task: Arc<Work>,
    wait_mask: SigSet,
    token: Option<u64>,
}

impl Drop for SigTimedWaitFut {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.task.signal_notifier.lock_save_irq().remove(token);
        }
    }
}

impl Future for SigTimedWaitFut {
    type Output = Result<SigId>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            let mut notifier = this.task.signal_notifier.lock_save_irq();
            let pending = this.task.pending_signals.load().bits()
                | this.task.process.pending_signals.lock_save_irq().bits();
            let blocked = this.task.sig_mask.load().bits();
            match elysia_lib::proc::signal::classify_sigwait_outcome(
                pending,
                this.wait_mask.bits(),
                blocked,
            ) {
                elysia_lib::proc::signal::SigWaitDecision::Match(sig_num) => {
                    if let Some(sig) = try_take_exact_signal(&this.task, sig_num) {
                        if let Some(token) = this.token.take() {
                            notifier.remove(token);
                        }
                        return Poll::Ready(Ok(sig));
                    }
                    // Another thread dequeued this signal concurrently; re-check.
                    drop(notifier);
                    continue;
                }
                elysia_lib::proc::signal::SigWaitDecision::Interrupt => {
                    if let Some(token) = this.token.take() {
                        notifier.remove(token);
                    }
                    return Poll::Ready(Err(KernelError::Interrupted));
                }
                elysia_lib::proc::signal::SigWaitDecision::Pending => {
                    if let Some(token) = this.token.take() {
                        notifier.remove(token);
                    }
                    this.token = Some(notifier.register(cx.waker()));
                    return Poll::Pending;
                }
            }
        }
    }
}

struct SigWaitOrTimeout {
    wait: SigTimedWaitFut,
    sleep: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl Future for SigWaitOrTimeout {
    type Output = Result<SigId>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Poll::Ready(res) = Pin::new(&mut this.wait).poll(cx) {
            return Poll::Ready(res);
        }
        if this.sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(KernelError::TryAgain));
        }
        Poll::Pending
    }
}

/// Linux `rt_sigtimedwait(2)` (x86_64 nr=128, aarch64 nr=137).
pub async fn sys_rt_sigtimedwait(
    _ctx: &ProcessCtx,
    uthese: TUA<SigSet>,
    uinfo: TUA<crate::process::thread_group::wait::SigInfo>,
    uts: TUA<crate::clock::timespec::TimeSpec>,
    sigsetsize: usize,
) -> Result<usize> {
    elysia_lib::proc::signal::validate_sigtimedwait_sigsetsize(sigsetsize, size_of::<SigSet>())
        .map_err(|_| KernelError::InvalidValue)?;

    let these_raw = copy_from_user(uthese).await?;
    let wait_mask = SigSet::from_bits_truncate(
        elysia_lib::proc::signal::sanitize_sigtimedwait_mask(these_raw.bits()),
    );

    let timeout = if !uts.is_null() {
        let ts = crate::clock::timespec::TimeSpec::copy_from_user(uts).await?;
        Some(
            elysia_lib::proc::signal::validate_sigtimedwait_timeout(ts.tv_sec, ts.tv_nsec)
                .map_err(|_| KernelError::InvalidValue)?,
        )
    } else {
        None
    };

    let task = current_work();
    let blocked_for_wait = SigSet::from_bits_truncate(!wait_mask.bits());
    let sig = if let Some(sig) = SignalFd::take_pending_signal_for(&task, blocked_for_wait) {
        sig
    } else if matches!(timeout, Some(d) if d.is_zero()) {
        return Err(KernelError::TryAgain);
    } else {
        let wait_fut = SigTimedWaitFut {
            task,
            wait_mask,
            token: None,
        };
        match timeout {
            Some(dur) => {
                SigWaitOrTimeout {
                    wait: wait_fut,
                    sleep: Box::pin(crate::drivers::timer::sleep(dur)),
                }
                .await?
            }
            None => wait_fut.await?,
        }
    };

    let sig_num = sig.user_id() as i32;
    if !uinfo.is_null() {
        let mut info = crate::process::thread_group::wait::SigInfo::zeroed();
        info.si_signo = sig_num;
        copy_to_user(uinfo, info).await?;
    }
    Ok(sig_num as usize)
}
