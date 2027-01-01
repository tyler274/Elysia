//! Linux `eventfd(2)` / `eventfd2(2)` kernel facade backed by
//! [`fs_anon::eventfd`].

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::{
    future::poll_fn,
    mem::size_of,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::Poll,
};
use elysia_lib::{
    error::{KernelError, Result},
    fs::OpenFlags,
    memory::address::UA,
    sync::waker_set::WakerSet,
};
use fs_anon::eventfd::{
    EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE, EventFdCore, validate_create_flags,
};

use crate::{
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    memory::uaccess::{copy_from_user, copy_to_user},
    process::{
        fd_table::FdFlags,
        thread_group::signal::{InterruptResult, Interruptable},
    },
    sched::syscall_ctx::ProcessCtx,
    sync::SpinLock,
};

struct EventFdState {
    core: EventFdCore,
    read_wakers: WakerSet,
    write_wakers: WakerSet,
}

type EventFdNotifyCb = Arc<dyn Fn() + Send + Sync>;

struct EventFdHook {
    id: u64,
    cb: EventFdNotifyCb,
}

struct EventFdInner {
    state: SpinLock<EventFdState>,
    hooks: SpinLock<Vec<EventFdHook>>,
    next_hook_id: AtomicU64,
}

impl EventFdInner {
    fn notify_hooks(&self) {
        let callbacks: Vec<EventFdNotifyCb> = self
            .hooks
            .lock_save_irq()
            .iter()
            .map(|h| h.cb.clone())
            .collect();
        for cb in callbacks {
            cb();
        }
    }
}

/// Cloneable kernel-internal handle for direct `eventfd` signaling and hook
/// registration (used by `KVM_IOEVENTFD` and `KVM_IRQFD` without holding async
/// `OpenFile` locks on the VM-exit fast path).
#[derive(Clone)]
pub struct EventFdHandle {
    inner: Arc<EventFdInner>,
}

impl EventFdHandle {
    /// Increments the eventfd counter by `add`, wakes blocked readers, and
    /// invokes registered kernel hooks after releasing the state lock.
    pub fn signal(&self, add: u64) -> bool {
        let should_notify = {
            let mut st = self.inner.state.lock_save_irq();
            let ok = st.core.try_write(add).unwrap_or(false);
            let readable = ok && st.core.is_readable();
            if readable {
                st.read_wakers.wake_all();
            }
            readable
        };
        if should_notify {
            self.inner.notify_hooks();
        }
        should_notify
    }

    /// Registers a kernel-side notification callback invoked after writes/signals.
    pub fn add_hook(&self, cb: EventFdNotifyCb) -> u64 {
        let id = self.inner.next_hook_id.fetch_add(1, Ordering::Relaxed);
        self.inner
            .hooks
            .lock_save_irq()
            .push(EventFdHook { id, cb });
        id
    }

    /// Removes a previously registered callback by `id`.
    pub fn remove_hook(&self, id: u64) {
        self.inner.hooks.lock_save_irq().retain(|h| h.id != id);
    }
}

pub struct EventFd {
    inner: Arc<EventFdInner>,
}

impl EventFd {
    fn new(initval: u64, semaphore: bool) -> Self {
        Self {
            inner: Arc::new(EventFdInner {
                state: SpinLock::new(EventFdState {
                    core: EventFdCore::new(initval, semaphore),
                    read_wakers: WakerSet::new(),
                    write_wakers: WakerSet::new(),
                }),
                hooks: SpinLock::new(Vec::new()),
                next_hook_id: AtomicU64::new(1),
            }),
        }
    }

    async fn read_impl(&self, buf: UA, count: usize, nonblock: bool) -> Result<usize> {
        if count < size_of::<u64>() {
            return Err(KernelError::InvalidValue);
        }
        loop {
            let val = {
                let mut st = self.inner.state.lock_save_irq();
                let out = st.core.try_read();
                if out.is_some() {
                    st.write_wakers.wake_all();
                }
                out
            };
            if let Some(v) = val {
                copy_to_user(buf.cast::<u64>(), v).await?;
                return Ok(size_of::<u64>());
            }
            if nonblock {
                return Err(KernelError::TryAgain);
            }
            let inner = self.inner.clone();
            let res = poll_fn(|cx| {
                let mut st = inner.state.lock_save_irq();
                if st.core.is_readable() {
                    Poll::Ready(())
                } else {
                    st.read_wakers.register(cx.waker());
                    Poll::Pending
                }
            })
            .interruptable()
            .await;
            if matches!(res, InterruptResult::Interrupted) {
                return Err(KernelError::Interrupted);
            }
        }
    }

    async fn write_impl(&self, buf: UA, count: usize, nonblock: bool) -> Result<usize> {
        if count < size_of::<u64>() {
            return Err(KernelError::InvalidValue);
        }
        let add: u64 = copy_from_user(buf.cast::<u64>()).await?;
        loop {
            let (done, readable) = {
                let mut st = self.inner.state.lock_save_irq();
                let ok = st
                    .core
                    .try_write(add)
                    .map_err(|_| KernelError::InvalidValue)?;
                let readable = ok && st.core.is_readable();
                if readable {
                    st.read_wakers.wake_all();
                }
                (ok, readable)
            };
            if done {
                if readable {
                    self.inner.notify_hooks();
                }
                return Ok(size_of::<u64>());
            }
            if nonblock {
                return Err(KernelError::TryAgain);
            }
            let inner = self.inner.clone();
            let res = poll_fn(|cx| {
                let mut st = inner.state.lock_save_irq();
                if st.core.try_write(0).is_ok()
                    && add <= fs_anon::eventfd::EFD_MAX_COUNTER - st.core.counter()
                {
                    Poll::Ready(())
                } else {
                    st.write_wakers.register(cx.waker());
                    Poll::Pending
                }
            })
            .interruptable()
            .await;
            if matches!(res, InterruptResult::Interrupted) {
                return Err(KernelError::Interrupted);
            }
        }
    }
}

#[async_trait]
impl FileOps for EventFd {
    fn as_eventfd_handle(&self) -> Option<EventFdHandle> {
        Some(EventFdHandle {
            inner: self.inner.clone(),
        })
    }

    fn anonymous_name(&self) -> Option<&'static str> {
        Some("anon_inode:[eventfd]")
    }

    async fn read(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        self.read_impl(buf, count, ctx.flags.contains(OpenFlags::O_NONBLOCK))
            .await
    }

    async fn readat(&mut self, buf: UA, count: usize, _offset: u64) -> Result<usize> {
        self.read_impl(buf, count, false).await
    }

    async fn write(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        self.write_impl(buf, count, ctx.flags.contains(OpenFlags::O_NONBLOCK))
            .await
    }

    async fn writeat(&mut self, buf: UA, count: usize, _offset: u64) -> Result<usize> {
        self.write_impl(buf, count, false).await
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            poll_fn(|cx| {
                let mut st = inner.state.lock_save_irq();
                if st.core.is_readable() {
                    Poll::Ready(Ok(()))
                } else {
                    st.read_wakers.register(cx.waker());
                    Poll::Pending
                }
            })
            .await
        })
    }

    fn poll_write_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            poll_fn(|cx| {
                let mut st = inner.state.lock_save_irq();
                if st.core.is_writable() {
                    Poll::Ready(Ok(()))
                } else {
                    st.write_wakers.register(cx.waker());
                    Poll::Pending
                }
            })
            .await
        })
    }
}

pub async fn sys_eventfd2(ctx: &ProcessCtx, initval: u32, flags: u32) -> Result<usize> {
    if !validate_create_flags(flags) {
        return Err(KernelError::InvalidValue);
    }
    let open_flags = if (flags & EFD_NONBLOCK) != 0 {
        OpenFlags::O_RDWR | OpenFlags::O_NONBLOCK
    } else {
        OpenFlags::O_RDWR
    };
    let fd_flags = if (flags & EFD_CLOEXEC) != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };
    let efd = EventFd::new(initval as u64, (flags & EFD_SEMAPHORE) != 0);
    let open_file = Arc::new(OpenFile::new(Box::new(efd), open_flags));
    let fd = ctx
        .shared()
        .fd_table
        .shared()
        .lock_save_irq()
        .insert_with_flags(open_file, fd_flags)?;
    Ok(fd.as_raw() as usize)
}
