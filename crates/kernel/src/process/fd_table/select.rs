use alloc::{boxed::Box, vec::Vec};
use core::{future::poll_fn, pin::pin, task::Poll};
use elysia_lib::{
    error::{KernelError, Result},
    memory::address::TUA,
    pod::Pod,
};

use super::Fd;
#[cfg(target_arch = "x86_64")]
use crate::clock::syscalls::itimer::TimeVal;
use crate::{
    clock::timespec::TimeSpec,
    drivers::timer::sleep,
    memory::uaccess::{
        UserCopyable, copy_from_user, copy_obj_array_from_user, copy_objs_to_user, copy_to_user,
    },
    process::thread_group::signal::{InterruptResult, Interruptable, SigSet},
    sched::syscall_ctx::ProcessCtx,
};

const SET_SIZE: usize = 1024;

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Pod)]
#[pod(crate = elysia_lib)]
pub struct FdSet {
    set: [u64; SET_SIZE / (8 * core::mem::size_of::<u64>())],
}

impl FdSet {
    fn iter_fds(&self, max: usize) -> impl Iterator<Item = Fd> {
        (0..max)
            .filter(|&fd| self.set[fd / 64] & (1 << (fd % 64)) != 0)
            .map(|fd| Fd(fd as i32))
    }

    fn zero(&mut self) {
        self.set = [0; _];
    }

    fn set_fd(&mut self, fd: Fd) {
        let fd = fd.as_raw();

        self.set[fd as usize / 64] |= 1 << (fd % 64);
    }
}

crate::impl_user_copyable_pod!(FdSet);

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct PSelect6SigMask {
    sigmask: TUA<SigSet>,
    sigsetsize: usize,
}

unsafe impl UserCopyable for PSelect6SigMask {}

/// Linux `select(2)` (`x86_64` nr=23): timeout uses POSIX `struct timeval` (microseconds).
#[cfg(target_arch = "x86_64")]
pub async fn sys_select(
    ctx: &ProcessCtx,
    max: i32,
    readfds: TUA<FdSet>,
    writefds: TUA<FdSet>,
    exceptfds: TUA<FdSet>,
    timeout: TUA<TimeVal>,
) -> Result<usize> {
    if max < 0 || max as usize > SET_SIZE {
        return Err(KernelError::InvalidValue);
    }
    let timeout_dur = if timeout.is_null() {
        None
    } else {
        let tv: TimeVal = copy_from_user(timeout).await?;
        Some(tv.to_duration()?)
    };
    pselect_with_timeout(
        ctx,
        max,
        readfds,
        writefds,
        exceptfds,
        timeout_dur,
        TUA::from_value(0),
    )
    .await
}

// TODO: handle exceptfds readiness semantics.
pub async fn sys_pselect6(
    ctx: &ProcessCtx,
    max: i32,
    readfds: TUA<FdSet>,
    writefds: TUA<FdSet>,
    exceptfds: TUA<FdSet>,
    timeout: TUA<TimeSpec>,
    mask: TUA<PSelect6SigMask>,
) -> Result<usize> {
    if max < 0 || max as usize > SET_SIZE {
        return Err(KernelError::InvalidValue);
    }
    let timeout_dur = if timeout.is_null() {
        None
    } else {
        Some(TimeSpec::copy_from_user(timeout).await?.into())
    };
    pselect_with_timeout(ctx, max, readfds, writefds, exceptfds, timeout_dur, mask).await
}

async fn pselect_with_timeout(
    ctx: &ProcessCtx,
    max: i32,
    readfds: TUA<FdSet>,
    writefds: TUA<FdSet>,
    exceptfds: TUA<FdSet>,
    timeout_dur: Option<core::time::Duration>,
    mask: TUA<PSelect6SigMask>,
) -> Result<usize> {
    let max = max as usize;
    let task = ctx.shared();
    let mut read_fd_set = if readfds.is_null() {
        None
    } else {
        Some(copy_from_user(readfds).await?)
    };
    let mut read_fds = Vec::new();
    let mut write_fd_set = if writefds.is_null() {
        None
    } else {
        Some(copy_from_user(writefds).await?)
    };
    let mut write_fds = Vec::new();
    let mut except_fd_set = if exceptfds.is_null() {
        None
    } else {
        Some(copy_from_user(exceptfds).await?)
    };
    let mut timeout_fut = if let Some(dur) = timeout_dur {
        Some(pin!(sleep(dur)))
    } else {
        None
    };
    if let Some(ref read_fd_set) = read_fd_set {
        for fd in read_fd_set.iter_fds(max) {
            let file = task
                .fd_table
                .shared()
                .lock_save_irq()
                .get(fd)
                .ok_or(KernelError::BadFd)?;
            let poll_fut = file.poll(PollFlags::POLLIN).await;
            read_fds.push((Box::pin(async move { poll_fut.await.map(|_| ()) }), fd));
        }
    }
    if let Some(ref write_fd_set) = write_fd_set {
        for fd in write_fd_set.iter_fds(max) {
            let file = task
                .fd_table
                .shared()
                .lock_save_irq()
                .get(fd)
                .ok_or(KernelError::BadFd)?;
            let poll_fut = file.poll(PollFlags::POLLOUT).await;
            write_fds.push((Box::pin(async move { poll_fut.await.map(|_| ()) }), fd));
        }
    }
    let mask = if mask.is_null() {
        None
    } else {
        let args: PSelect6SigMask = copy_from_user(mask).await?;
        if args.sigsetsize != core::mem::size_of::<SigSet>() {
            return Err(KernelError::InvalidValue);
        }
        if args.sigmask.is_null() {
            None
        } else {
            Some(copy_from_user(args.sigmask).await?)
        }
    };
    let old_sigmask = task.sig_mask.load();
    if let Some(mut new_sigmask) = mask {
        new_sigmask.remove(SigSet::UNMASKABLE_SIGNALS);
        task.sig_mask.store(new_sigmask);
    }
    if let Some(ref mut read_fd_set) = read_fd_set {
        read_fd_set.zero();
    }
    if let Some(ref mut write_fd_set) = write_fd_set {
        write_fd_set.zero();
    }
    if let Some(ref mut except_fd_set) = except_fd_set {
        except_fd_set.zero();
    }
    let wait_res = poll_fn(|cx| {
        let mut num_ready: usize = 0;
        for (fut, fd) in read_fds.iter_mut() {
            if fut.as_mut().poll(cx).is_ready() {
                if let Some(ref mut read_fd_set) = read_fd_set {
                    read_fd_set.set_fd(*fd);
                }
                num_ready += 1;
            }
        }
        for (fut, fd) in write_fds.iter_mut() {
            if fut.as_mut().poll(cx).is_ready() {
                if let Some(ref mut write_fd_set) = write_fd_set {
                    write_fd_set.set_fd(*fd);
                }
                num_ready += 1;
            }
        }
        if num_ready == 0 {
            if let Some(ref mut timeout) = timeout_fut {
                timeout.as_mut().poll(cx).map(|_| 0)
            } else {
                Poll::Pending
            }
        } else {
            Poll::Ready(num_ready)
        }
    })
    .interruptable()
    .await;
    if mask.is_some() {
        task.sig_mask.store(old_sigmask);
    }
    let n = match wait_res {
        InterruptResult::Interrupted => return Err(KernelError::Interrupted),
        InterruptResult::Uninterrupted(n) => n,
    };
    let r = if let Some(s) = read_fd_set {
        copy_to_user(readfds, s).await
    } else {
        Ok(())
    };
    let w = if let Some(s) = write_fd_set {
        copy_to_user(writefds, s).await
    } else {
        Ok(())
    };
    let e = if let Some(s) = except_fd_set {
        copy_to_user(exceptfds, s).await
    } else {
        Ok(())
    };
    r?;
    w?;
    e?;
    Ok(n)
}

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug)]
    pub struct PollFlags: i16 {
        const POLLIN     = 0x001; // Read
        const POLLPRI    = 0x002; // Priority ready (mainly sockets)
        const POLLOUT    = 0x004; // Write
        const POLLERR    = 0x008; // Any errors.
        const POLLHUP    = 0x010; // Hangup
        const POLLNVAL   = 0x020;
        const POLLRDNORM = 0x040;
        const POLLRDBAND = 0x080;
        const POLLWRNORM = 0x100;
        const POLLWRBAND = 0x200;
        const POLLMSG    = 0x400;
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PollFd {
    fd: Fd,
    events: PollFlags,
    revents: PollFlags,
}

unsafe impl UserCopyable for PollFd {}

#[cfg(target_arch = "x86_64")]
pub async fn sys_poll(
    ctx: &ProcessCtx,
    ufds: TUA<PollFd>,
    nfds: u32,
    timeout_ms: i32,
) -> Result<usize> {
    let duration = if timeout_ms < 0 {
        None
    } else {
        Some(core::time::Duration::from_millis(timeout_ms as u64))
    };
    ppoll_with_timeout(ctx, ufds, nfds, duration).await
}

pub async fn sys_ppoll(
    ctx: &ProcessCtx,
    ufds: TUA<PollFd>,
    nfds: u32,
    timeout: TUA<TimeSpec>,
    _sigmask: TUA<SigSet>,
    _sigset_len: usize,
) -> Result<usize> {
    let duration = if timeout.is_null() {
        None
    } else {
        Some(copy_from_user(timeout).await?.into())
    };
    ppoll_with_timeout(ctx, ufds, nfds, duration).await
}

async fn ppoll_with_timeout(
    ctx: &ProcessCtx,
    ufds: TUA<PollFd>,
    nfds: u32,
    timeout: Option<core::time::Duration>,
) -> Result<usize> {
    let task = ctx.shared();

    let mut poll_fds = copy_obj_array_from_user(ufds, nfds as _).await?;

    let mut timeout_fut = if let Some(duration) = timeout {
        Some(pin!(sleep(duration)))
    } else {
        None
    };

    let fds = {
        let _fd_table_arc = task.fd_table.shared();
        let Nonefd_table = _fd_table_arc.lock_save_irq();
        poll_fds
            .iter()
            .map(|poll_fd| {
                if !pipe::is_poll_fd_active(poll_fd.fd.as_raw()) {
                    Ok(None)
                } else {
                    fd_table.get(poll_fd.fd).ok_or(KernelError::BadFd).map(Some)
                }
            })
            .collect::<Result<Vec<_>>>()?
    };
    let mut futs = Vec::new();
    for (poll_fd, open_file) in poll_fds.iter_mut().zip(fds) {
        poll_fd.revents = PollFlags::empty();
        let Some(open_file) = open_file else {
            continue;
        };
        let poll_fut = open_file.poll(poll_fd.events).await;
        futs.push(Box::pin(async {
            poll_fd.revents = poll_fut.await?;
            Ok(())
        }));
    }

    let wait_res = poll_fn(|cx| {
        let mut num_ready = 0;

        for fut in futs.iter_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => num_ready += 1,
                Poll::Ready(Err(e)) => return Poll::Ready(Err::<_, KernelError>(e)),
                Poll::Pending => continue,
            }
        }

        if num_ready == 0 {
            if let Some(ref mut timeout) = timeout_fut {
                timeout.as_mut().poll(cx).map(|_| Ok(0))
            } else {
                Poll::Pending
            }
        } else {
            Poll::Ready(Ok(num_ready))
        }
    })
    .interruptable()
    .await;

    drop(futs);

    let num_ready = match wait_res {
        InterruptResult::Interrupted => return Err(KernelError::Interrupted),
        InterruptResult::Uninterrupted(r) => r?,
    };

    copy_objs_to_user(&poll_fds, ufds).await?;

    Ok(num_ready)
}
