//! Linux `epoll` kernel facade backed by the pure-safe `#![forbid(unsafe_code)]`
//! crate [`epoll`].

use crate::{
    clock::timespec::TimeSpec,
    drivers::timer::sleep,
    fs::{fops::FileOps, open_file::OpenFile},
    memory::uaccess::{copy_from_user, copy_objs_to_user},
    process::{
        fd_table::{Fd, FdFlags, select::PollFlags},
        thread_group::signal::{InterruptResult, Interruptable, SigSet},
    },
    sched::syscall_ctx::ProcessCtx,
    sync::SpinLock,
};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    future::{Future, poll_fn},
    pin::Pin,
    task::Poll,
    time::Duration,
};
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::OpenFlags,
    memory::address::TUA,
};
use epoll::{
    EPOLL_CLOEXEC, EPOLLET, EpollError, EpollEventDesc, EpollTable, validate_create_flags,
    validate_maxevents,
};
pub use epoll::{EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD};
#[cfg_attr(target_arch = "x86_64", repr(C, packed))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
#[derive(Clone, Copy, Debug, elysia_lib::pod::Pod)]
#[pod(crate = elysia_lib)]
pub struct EpollEvent {
    pub events: u32,
    #[cfg(not(target_arch = "x86_64"))]
    pub _pad: u32,
    pub data: u64,
}
const _: () = {
    #[cfg(target_arch = "x86_64")]
    assert!(core::mem::size_of::<EpollEvent>() == 12);
    #[cfg(not(target_arch = "x86_64"))]
    assert!(core::mem::size_of::<EpollEvent>() == 16);
};
crate::impl_user_copyable_pod!(EpollEvent);
impl EpollEvent {
    fn to_desc(self) -> EpollEventDesc {
        EpollEventDesc {
            events: self.events,
            data: self.data,
        }
    }
    fn from_desc(desc: EpollEventDesc) -> Self {
        Self {
            events: desc.events,
            #[cfg(not(target_arch = "x86_64"))]
            _pad: 0,
            data: desc.data,
        }
    }
}
fn map_err(err: EpollError) -> KernelError {
    match err {
        EpollError::InvalidValue => KernelError::InvalidValue,
        EpollError::AlreadyExists => FsError::AlreadyExists.into(),
        EpollError::NotFound => FsError::NotFound.into(),
    }
}
pub struct Epoll {
    watches: Arc<SpinLock<EpollTable<Arc<OpenFile>>>>,
}
impl Epoll {
    pub fn new() -> Self {
        Self {
            watches: Arc::new(SpinLock::new(EpollTable::new())),
        }
    }
}
type PollFut = Pin<Box<dyn Future<Output = Result<PollFlags>> + Send>>;
fn snapshot_watches(
    watches: &SpinLock<EpollTable<Arc<OpenFile>>>,
) -> Vec<(i32, u64, EpollEvent, Arc<OpenFile>, PollFlags)> {
    watches
        .lock_save_irq()
        .active_watches()
        .map(|(fd, desc, wgen, file)| {
            (
                fd,
                wgen,
                EpollEvent::from_desc(desc),
                file.clone(),
                PollFlags::from_bits_truncate(desc.events as _),
            )
        })
        .collect()
}
fn poll_nested_epoll(
    root: Arc<SpinLock<EpollTable<Arc<OpenFile>>>>,
) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'static>> {
    Box::pin(async move {
        let mut budget = epoll::EpollNestBudget::default();
        let mut queue = Vec::new();
        if budget.enter_table(Arc::as_ptr(&root) as usize, 0) {
            queue.push((root, 0usize));
        }
        let mut futs: Vec<PollFut> = Vec::new();
        while let Some((watches, depth)) = queue.pop() {
            for (_fd, _g, _ev, file, flags) in snapshot_watches(&watches) {
                if let Some(tbl) = file.epoll_watches().cloned() {
                    if budget.enter_table(Arc::as_ptr(&tbl) as usize, depth + 1) {
                        queue.push((tbl, depth + 1));
                    }
                } else if budget.take_leaf(Arc::as_ptr(&file) as usize) {
                    futs.push(Box::pin(file.poll_peek(flags).await));
                }
            }
        }
        poll_fn(move |cx| {
            let mut ready = false;
            futs.retain_mut(|fut| match fut.as_mut().poll(cx) {
                Poll::Ready(res) => {
                    ready |= res.is_ok_and(|r| !r.is_empty());
                    false
                }
                Poll::Pending => true,
            });
            ready.then_some(Ok(())).map_or(Poll::Pending, Poll::Ready)
        })
        .await
    })
}
#[async_trait::async_trait]
impl FileOps for Epoll {
    async fn readat(
        &mut self,
        _buf: elysia_lib::memory::address::UA,
        _count: usize,
        _offset: u64,
    ) -> Result<usize> {
        Err(KernelError::NotSupported)
    }
    async fn writeat(
        &mut self,
        _buf: elysia_lib::memory::address::UA,
        _count: usize,
        _offset: u64,
    ) -> Result<usize> {
        Err(KernelError::NotSupported)
    }
    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        poll_nested_epoll(self.watches.clone())
    }
    fn as_epoll_watches(&self) -> Option<Arc<SpinLock<EpollTable<Arc<OpenFile>>>>> {
        Some(self.watches.clone())
    }
}
pub async fn sys_epoll_create1(ctx: &ProcessCtx, flags: u32) -> Result<usize> {
    if !validate_create_flags(flags) {
        return Err(KernelError::InvalidValue);
    }
    let task = ctx.shared();
    let file = Arc::new(OpenFile::new(Box::new(Epoll::new()), OpenFlags::empty()));
    let fd_flags = if flags & EPOLL_CLOEXEC != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };
    let fd = task
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, fd_flags)?;
    Ok(fd.as_raw() as usize)
}
fn epoll_watches(epoll_file: &OpenFile) -> Result<Arc<SpinLock<EpollTable<Arc<OpenFile>>>>> {
    epoll_file
        .epoll_watches()
        .cloned()
        .ok_or(KernelError::InvalidValue)
}
/// Removes closed descriptors from this task's epoll instances when no
/// remaining open descriptor still references the same open file description.
pub(crate) fn prune_closed_files(task: &crate::process::Task, closed: &[(Fd, Arc<OpenFile>)]) {
    if closed.is_empty() {
        return;
    }
    let (tables, to_prune) = {
        let fds = task.fd_table.lock_save_irq();
        let tables: Vec<_> = fds
            .iter_entries()
            .filter_map(|(_, f)| f.epoll_watches().cloned())
            .collect();
        if tables.is_empty() {
            return;
        }
        let to_prune: Vec<_> = closed
            .iter()
            .filter(|(_, cf)| !fds.iter_entries().any(|(_, f)| Arc::ptr_eq(f, cf)))
            .cloned()
            .collect();
        (tables, to_prune)
    };
    let mut dropped = Vec::new();
    for tbl_arc in tables {
        let mut tbl = tbl_arc.lock_save_irq();
        for (fd, file) in &to_prune {
            if let Some((_, old)) = tbl.remove_if(fd.as_raw(), |h| Arc::ptr_eq(h, file)) {
                dropped.push(old);
            }
        }
    }
    drop(dropped);
}
pub async fn sys_epoll_ctl(
    ctx: &ProcessCtx,
    epfd: Fd,
    op: i32,
    fd: Fd,
    event_ptr: TUA<EpollEvent>,
) -> Result<usize> {
    let task = ctx.shared();
    let (epoll_file, target_file) = {
        let fds = task.fd_table.lock_save_irq();
        (
            fds.get(epfd).ok_or(KernelError::BadFd)?,
            fds.get(fd).ok_or(KernelError::BadFd)?,
        )
    };
    let event = match op {
        EPOLL_CTL_ADD | EPOLL_CTL_MOD => {
            if Arc::ptr_eq(&epoll_file, &target_file) {
                return Err(KernelError::InvalidValue);
            }
            Some(copy_from_user(event_ptr).await?)
        }
        EPOLL_CTL_DEL => None,
        _ => return Err(KernelError::InvalidValue),
    };
    let watches = epoll_watches(&epoll_file)?;
    let dropped = {
        let mut tbl = watches.lock_save_irq();
        match op {
            EPOLL_CTL_ADD => tbl
                .add_or_replace_if(
                    fd.as_raw(),
                    event.unwrap().to_desc(),
                    target_file,
                    Arc::ptr_eq,
                )
                .map_err(map_err)?,
            EPOLL_CTL_MOD => Some(
                tbl.modify_replace(fd.as_raw(), event.unwrap().to_desc(), target_file)
                    .map_err(map_err)?,
            ),
            EPOLL_CTL_DEL => Some(tbl.remove(fd.as_raw()).map_err(map_err)?.1),
            _ => unreachable!(),
        }
    };
    drop(dropped);
    Ok(0)
}
pub async fn sys_epoll_pwait(
    ctx: &ProcessCtx,
    epfd: Fd,
    events_ptr: TUA<EpollEvent>,
    maxevents: i32,
    timeout: i32,
    sigmask: TUA<SigSet>,
    sigsetsize: usize,
) -> Result<usize> {
    let duration = (timeout >= 0).then(|| Duration::from_millis(timeout as u64));
    epoll_pwait_inner(
        ctx, epfd, events_ptr, maxevents, duration, sigmask, sigsetsize,
    )
    .await
}
pub async fn sys_epoll_pwait2(
    ctx: &ProcessCtx,
    epfd: Fd,
    events_ptr: TUA<EpollEvent>,
    maxevents: i32,
    timeout_ptr: TUA<TimeSpec>,
    sigmask: TUA<SigSet>,
    sigsetsize: usize,
) -> Result<usize> {
    let duration = if timeout_ptr.is_null() {
        None
    } else {
        Some(Duration::from(TimeSpec::copy_from_user(timeout_ptr).await?))
    };
    epoll_pwait_inner(
        ctx, epfd, events_ptr, maxevents, duration, sigmask, sigsetsize,
    )
    .await
}
async fn epoll_pwait_inner(
    ctx: &ProcessCtx,
    epfd: Fd,
    events_ptr: TUA<EpollEvent>,
    maxevents: i32,
    timeout: Option<Duration>,
    sigmask: TUA<SigSet>,
    _sigsetsize: usize,
) -> Result<usize> {
    let max_ev = validate_maxevents(maxevents).ok_or(KernelError::InvalidValue)?;
    let task = ctx.shared();
    let epoll_file = task
        .fd_table
        .lock_save_irq()
        .get(epfd)
        .ok_or(KernelError::BadFd)?;
    let mask = if sigmask.is_null() {
        None
    } else {
        Some(copy_from_user(sigmask).await?)
    };
    let old_sigmask = task.sig_mask.load();
    if let Some(mut m) = mask {
        m.remove(SigSet::UNMASKABLE_SIGNALS);
        task.sig_mask.store(m);
    }
    let immediate = timeout.is_some_and(|d| d.is_zero());
    let mut timeout_fut = timeout.filter(|d| !d.is_zero()).map(|d| Box::pin(sleep(d)));
    let watches = epoll_watches(&epoll_file)?;
    let fds_and_events = snapshot_watches(&watches);
    let mut poll_futs = Vec::with_capacity(fds_and_events.len());
    for (wfd, wgen, event, file, poll_flags) in fds_and_events {
        let mut subs = Vec::new();
        if (event.events & EPOLLET) != 0 && poll_flags.bits().count_ones() > 1 {
            for bit in [PollFlags::POLLIN, PollFlags::POLLOUT, PollFlags::POLLPRI] {
                if poll_flags.contains(bit) {
                    let fut: PollFut = Box::pin(file.poll(bit).await);
                    subs.push((bit.bits() as u32, Some(fut)));
                }
            }
        } else {
            let fut: PollFut = Box::pin(file.poll(poll_flags).await);
            subs.push((poll_flags.bits() as u32, Some(fut)));
        }
        let gens = file.poll_edge_gens().await;
        poll_futs.push((wfd, wgen, event, gens, subs));
    }
    let mut ready_events: Vec<EpollEvent> = Vec::new();
    let wait_res = poll_fn(|cx| {
        for (wfd, wgen, event, gens, subs) in poll_futs.iter_mut() {
            let (mut ready_bits, mut pending_bits) = (0u32, 0u32);
            for (bit, fut_slot) in subs.iter_mut() {
                let Some(fut) = fut_slot.as_mut() else {
                    continue;
                };
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(revents)) => {
                        *fut_slot = None;
                        ready_bits |= revents.bits() as u32;
                    }
                    Poll::Ready(Err(_)) => *fut_slot = None,
                    Poll::Pending => pending_bits |= *bit,
                }
            }
            if ready_bits != 0 || pending_bits != 0 {
                let (ig, og) = gens.unzip();
                let deliver = watches.lock_save_irq().record_poll_outcome_with_gens(
                    *wfd,
                    *wgen,
                    ready_bits,
                    pending_bits,
                    ig,
                    og,
                );
                if deliver != 0 {
                    let mut out_event = *event;
                    out_event.events = deliver;
                    ready_events.push(out_event);
                    if ready_events.len() == max_ev {
                        break;
                    }
                }
            }
        }
        if !ready_events.is_empty() {
            return Poll::Ready(true);
        }
        if immediate {
            return Poll::Ready(false);
        }
        if let Some(ref mut t) = timeout_fut
            && t.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(false);
        }
        Poll::Pending
    })
    .interruptable()
    .await;
    if mask.is_some() {
        task.sig_mask.store(old_sigmask);
    }
    match wait_res {
        InterruptResult::Interrupted => Err(KernelError::Interrupted),
        InterruptResult::Uninterrupted(true) => {
            copy_objs_to_user(&ready_events, events_ptr).await?;
            Ok(ready_events.len())
        }
        InterruptResult::Uninterrupted(false) => Ok(0),
    }
}
