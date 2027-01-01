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
    sync::waker_set::{OVERFLOW_TOKEN, WakerSet},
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
type EpollTableArc = Arc<SpinLock<EpollTable<Arc<OpenFile>>>>;
type EpollWakersArc = Arc<SpinLock<WakerSet>>;
type WatchedTable = (EpollTableArc, EpollWakersArc, u64);

fn wake_epoll_change_wakers(cw: &EpollWakersArc) {
    let waiters = cw.lock_save_irq().take_all();
    for (_, (waker, ())) in waiters {
        waker.wake();
    }
}

fn register_outside_lock(cw: &EpollWakersArc, old: Option<u64>, waker: &core::task::Waker) -> u64 {
    let maybe_tok = match old {
        Some(tok) => cw.lock_save_irq().refresh_or_register(tok, waker),
        None => cw.lock_save_irq().register_bounded(waker),
    };
    if let Some(tok) = maybe_tok {
        tok
    } else {
        waker.wake_by_ref();
        OVERFLOW_TOKEN
    }
}

struct EpollWakerGuards {
    tokens: Vec<(EpollWakersArc, u64)>,
}

impl EpollWakerGuards {
    fn new() -> Self {
        Self { tokens: Vec::new() }
    }

    fn refresh(&mut self, tables: &[WatchedTable], waker: &core::task::Waker) {
        if self.tokens.len() != tables.len() {
            self.clear();
            self.tokens.reserve(tables.len());
            for (_, cw, _) in tables {
                let tok = register_outside_lock(cw, None, waker);
                self.tokens.push((cw.clone(), tok));
            }
            return;
        }
        for ((_, cw, _), (_, tok)) in tables.iter().zip(self.tokens.iter_mut()) {
            let old = *tok;
            let new_tok = register_outside_lock(cw, Some(old), waker);
            if new_tok != old {
                let removed = cw.lock_save_irq().take_token(old);
                drop(removed);
                *tok = new_tok;
            }
        }
    }

    fn clear(&mut self) {
        for (cw, tok) in self.tokens.drain(..) {
            let removed = cw.lock_save_irq().take_token(tok);
            drop(removed);
        }
    }
}

impl Drop for EpollWakerGuards {
    fn drop(&mut self) {
        self.clear();
    }
}

pub struct Epoll {
    watches: EpollTableArc,
    change_wakers: EpollWakersArc,
}
impl Epoll {
    pub fn new() -> Self {
        Self {
            watches: Arc::new(SpinLock::new(EpollTable::new())),
            change_wakers: Arc::new(SpinLock::new(WakerSet::new())),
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
    root: EpollTableArc,
    root_wakers: EpollWakersArc,
) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'static>> {
    Box::pin(async move {
        let mut rebuilds = 0u32;
        loop {
            let mut budget = epoll::EpollNestBudget::default();
            let mut queue = Vec::new();
            let mut watched_tables: Vec<WatchedTable> = Vec::new();
            if budget.enter_table(Arc::as_ptr(&root) as usize, 0) {
                queue.push((root.clone(), root_wakers.clone(), 0usize));
            }
            let mut futs: Vec<PollFut> = Vec::new();
            while let Some((watches, wakers, depth)) = queue.pop() {
                let (obs_gen, items) = {
                    let guard = watches.lock_save_irq();
                    let items: Vec<_> = guard
                        .active_watches()
                        .map(|(_fd, desc, _wgen, file)| {
                            (
                                file.clone(),
                                PollFlags::from_bits_truncate(desc.events as _),
                            )
                        })
                        .collect();
                    (guard.change_gen(), items)
                };
                watched_tables.push((watches, wakers, obs_gen));
                for (file, flags) in items {
                    if let Some((tbl, cw)) = file
                        .epoll_watches()
                        .cloned()
                        .zip(file.epoll_change_wakers().cloned())
                    {
                        if budget.enter_table(Arc::as_ptr(&tbl) as usize, depth + 1) {
                            queue.push((tbl, cw, depth + 1));
                        }
                    } else if budget.take_leaf(Arc::as_ptr(&file) as usize) {
                        futs.push(Box::pin(file.poll_peek(flags).await));
                    }
                }
            }
            let mut guards = EpollWakerGuards::new();
            let changed = poll_fn(|cx| {
                let mut ready = false;
                futs.retain_mut(|fut| match fut.as_mut().poll(cx) {
                    Poll::Ready(res) => {
                        ready |= res.is_ok_and(|r| !r.is_empty());
                        false
                    }
                    Poll::Pending => true,
                });
                if ready {
                    return Poll::Ready(false);
                }
                guards.refresh(&watched_tables, cx.waker());
                if watched_tables
                    .iter()
                    .any(|(tbl, _, obs_gen)| tbl.lock_save_irq().change_gen() != *obs_gen)
                {
                    return Poll::Ready(true);
                }
                Poll::Pending
            })
            .await;
            drop(guards);
            if !changed {
                return Ok(());
            }
            rebuilds += 1;
            if rebuilds >= 4 {
                rebuilds = 0;
                let mut yielded = false;
                poll_fn(|cx| {
                    if yielded {
                        Poll::Ready(())
                    } else {
                        yielded = true;
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                })
                .await;
            }
        }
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
        poll_nested_epoll(self.watches.clone(), self.change_wakers.clone())
    }
    fn as_epoll_watches(&self) -> Option<EpollTableArc> {
        Some(self.watches.clone())
    }
    fn as_epoll_change_wakers(&self) -> Option<EpollWakersArc> {
        Some(self.change_wakers.clone())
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
        .shared()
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
        let _fds_arc = task.fd_table.shared();
        let Nonefds = _fds_arc.lock_save_irq();
        let tables: Vec<_> = fds
            .iter_entries()
            .filter_map(|(_, f)| {
                Some((
                    f.epoll_watches().cloned()?,
                    f.epoll_change_wakers().cloned(),
                ))
            })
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
    for (tbl_arc, cw_opt) in tables {
        let mut changed = false;
        {
            let mut tbl = tbl_arc.lock_save_irq();
            for (fd, file) in &to_prune {
                if let Some((_, old)) = tbl.remove_if(fd.as_raw(), |h| Arc::ptr_eq(h, file)) {
                    dropped.push(old);
                    changed = true;
                }
            }
        }
        if changed && let Some(cw) = cw_opt {
            wake_epoll_change_wakers(&cw);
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
        let _fds_arc = task.fd_table.shared();
        let Nonefds = _fds_arc.lock_save_irq();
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
    if let Some(cw) = epoll_file.epoll_change_wakers() {
        wake_epoll_change_wakers(cw);
    }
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
        .shared()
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
