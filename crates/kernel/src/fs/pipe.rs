use crate::{
    clock::realtime::date,
    kernel::kpipe::KPipe,
    memory::uaccess::copy_to_user,
    process::{
        fd_table::{Fd, FdFlags},
        thread_group::signal::{InterruptResult, Interruptable, SigId},
    },
    sched::{current_work, syscall_ctx::ProcessCtx},
    sync::{CondVar, SpinLock},
};
use alloc::{boxed::Box, collections::BTreeMap, sync::Arc};
use async_trait::async_trait;
use core::{
    any::Any,
    future,
    pin::{Pin, pin},
    sync::atomic::{AtomicU64, Ordering},
    task::Poll,
    time::Duration,
};
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::{
        FileType, Inode, InodeId, OpenFlags, SeekFrom,
        attr::{FileAttr, FilePermissions},
        pathbuf::PathBuf,
    },
    memory::{
        PAGE_SIZE,
        address::{TUA, UA},
    },
    proc::ids::{Gid, Uid},
    sync::condvar::WakeupType,
};
use pipe::{
    FifoCounts, FifoOpenAction, MAX_NAMED_FIFOS, NonblockReadDecision, PIPE_INODE_MODE, WritePoll,
    close_fifo_end, decide_nonblock_read, decide_write, poll_pipe_channel, read_pipe_blocking,
    try_open_fifo, wait_read_or_eof_with,
};

use super::{
    fops::FileOps,
    open_file::{FileCtx, OpenFile},
};

struct PipeInode {
    id: InodeId,
    time: Duration,
    uid: Uid,
    gid: Gid,
}

#[async_trait]
impl Inode for PipeInode {
    fn id(&self) -> InodeId {
        self.id
    }
    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            id: self.id,
            size: 0,
            block_size: PAGE_SIZE as _,
            blocks: 0,
            atime: self.time,
            btime: self.time,
            mtime: self.time,
            ctime: self.time,
            file_type: FileType::Fifo,
            permissions: FilePermissions::from_bits_retain(PIPE_INODE_MODE),
            nlinks: 1,
            uid: self.uid,
            gid: self.gid,
        })
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[derive(Clone)]
pub(crate) struct PipeChan {
    buf: KPipe,
    counts: CondVar<FifoCounts>,
}

static FIFOS: SpinLock<BTreeMap<(u64, u64), Arc<PipeChan>>> = SpinLock::new(BTreeMap::new());

pub struct PipeEnd {
    pub(crate) chan: Arc<PipeChan>,
    pub(crate) fifo_key: Option<(u64, u64)>,
    can_read: bool,
    can_write: bool,
}

impl PipeEnd {
    async fn wait_read_or_eof(&self) -> Result<bool> {
        let rf = self.chan.buf.read_ready();
        let gf = self
            .chan
            .counts
            .wait_until(|c| (c.writers == 0).then_some(()));
        match wait_read_or_eof_with(rf, gf).interruptable().await {
            InterruptResult::Interrupted => Err(KernelError::Interrupted),
            InterruptResult::Uninterrupted(gone) => Ok(gone),
        }
    }

    async fn do_write(&self, write_fut: impl Future<Output = Result<usize>>) -> Result<usize> {
        let mut wf = pin!(write_fut);
        let mut gf = pin!(
            self.chan
                .counts
                .wait_until(|c| (c.readers == 0).then_some(()))
        );
        match future::poll_fn(move |cx| {
            let gone = gf.as_mut().poll(cx).is_ready();
            let wp = if gone {
                Poll::Pending
            } else {
                wf.as_mut().poll(cx)
            };
            match decide_write(gone, wp.is_ready()) {
                WritePoll::BrokenPipe => {
                    current_work().process.deliver_signal(SigId::SIGPIPE);
                    Poll::Ready(Err(KernelError::BrokenPipe))
                }
                WritePoll::DataReady => wp,
                WritePoll::Pending => Poll::Pending,
            }
        })
        .interruptable()
        .await
        {
            InterruptResult::Interrupted => Err(KernelError::Interrupted),
            InterruptResult::Uninterrupted(r) => r,
        }
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        let mut empty = false;
        self.chan.counts.update(|c| {
            empty = close_fifo_end(c, self.can_read, self.can_write);
            WakeupType::All
        });
        if empty && let Some(key) = self.fifo_key {
            let mut map = FIFOS.lock_save_irq();
            if map.get(&key).is_some_and(|e| Arc::ptr_eq(e, &self.chan)) {
                let mut idle = false;
                self.chan.counts.update(|c| {
                    idle = c.readers == 0 && c.writers == 0;
                    WakeupType::None
                });
                if idle {
                    map.remove(&key);
                }
            }
        }
    }
}

#[async_trait]
impl FileOps for PipeEnd {
    fn is_pipe(&self) -> bool {
        true
    }
    fn as_pipe_end(&self) -> Option<&PipeEnd> {
        Some(self)
    }
    fn poll_edge_gens(&self) -> Option<(u64, u64)> {
        Some((
            self.chan.buf.read_edge_gen(),
            self.chan.buf.write_edge_gen(),
        ))
    }
    fn poll_override(
        &self,
        events: crate::process::fd_table::select::PollFlags,
    ) -> Option<super::fops::PollFlagsFut> {
        let (chan, cr, cw, req) = (
            self.chan.clone(),
            self.can_read,
            self.can_write,
            events.bits(),
        );
        Some(Box::pin(async move {
            let snap = || {
                let mut cnt = FifoCounts::default();
                chan.counts.update(|c| {
                    cnt = *c;
                    WakeupType::None
                });
                (
                    !chan.buf.is_empty(),
                    !chan.buf.is_full(),
                    cnt.writers == 0,
                    cnt.readers == 0,
                )
            };
            let rev = poll_pipe_channel(
                || chan.buf.read_ready(),
                || chan.buf.write_ready(),
                || chan.counts.wait_until(|c| (c.writers == 0).then_some(())),
                || chan.counts.wait_until(|c| (c.readers == 0).then_some(())),
                snap,
                cr,
                cw,
                req,
            )
            .await;
            Ok(crate::process::fd_table::select::PollFlags::from_bits_retain(rev))
        }))
    }
    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let chan = self.chan.clone();
        Box::pin(async move {
            let gf = chan.counts.wait_until(|c| (c.writers == 0).then_some(()));
            let _ = wait_read_or_eof_with(chan.buf.read_ready(), gf).await;
            Ok(())
        })
    }
    fn poll_write_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let chan = self.chan.clone();
        Box::pin(async move {
            let gf = chan.counts.wait_until(|c| (c.readers == 0).then_some(()));
            let _ = wait_read_or_eof_with(chan.buf.write_ready(), gf).await;
            Ok(())
        })
    }
    async fn read(&mut self, ctx: &mut FileCtx, u_buf: UA, count: usize) -> Result<usize> {
        if !self.can_read {
            return Err(KernelError::BadFd);
        }
        if count == 0 {
            return Ok(0);
        }
        if ctx.flags.contains(OpenFlags::O_NONBLOCK) {
            let n = self.chan.buf.try_copy_to_user(u_buf, count).await?;
            let mut gone = false;
            if n == 0 {
                self.chan.counts.update(|c| {
                    gone = c.writers == 0;
                    WakeupType::None
                });
            }
            return match decide_nonblock_read(n, gone) {
                NonblockReadDecision::Bytes(b) => Ok(b),
                NonblockReadDecision::Eof => Ok(0),
                NonblockReadDecision::WouldBlock => Err(KernelError::TryAgain),
            };
        }
        self.readat(u_buf, count, 0).await
    }
    async fn readat(&mut self, u_buf: UA, count: usize, _off: u64) -> Result<usize> {
        if !self.can_read {
            return Err(KernelError::BadFd);
        }
        if count == 0 {
            return Ok(0);
        }
        read_pipe_blocking(
            || self.chan.buf.try_copy_to_user(u_buf, count),
            || self.wait_read_or_eof(),
        )
        .await
    }
    async fn write(&mut self, _ctx: &mut FileCtx, u_buf: UA, count: usize) -> Result<usize> {
        self.writeat(u_buf, count, 0).await
    }
    async fn writeat(&mut self, u_buf: UA, count: usize, _off: u64) -> Result<usize> {
        if !self.can_write {
            return Err(KernelError::BadFd);
        }
        if count == 0 {
            return Ok(0);
        }
        self.do_write(self.chan.buf.copy_from_user(u_buf, count))
            .await
    }
    async fn seek(&mut self, _ctx: &mut FileCtx, _pos: SeekFrom) -> Result<u64> {
        Err(KernelError::SeekPipe)
    }
    async fn splice_into(
        &mut self,
        _ctx: &mut FileCtx,
        kbuf: &KPipe,
        count: usize,
    ) -> Result<usize> {
        if !self.can_read {
            return Err(KernelError::InvalidValue);
        }
        loop {
            if !self.chan.buf.is_empty() {
                return Ok(kbuf.splice_from(&self.chan.buf, count).await);
            }
            if self.wait_read_or_eof().await? && self.chan.buf.is_empty() {
                return Ok(0);
            }
        }
    }
    async fn splice_from(
        &mut self,
        _ctx: &mut FileCtx,
        kbuf: &KPipe,
        count: usize,
    ) -> Result<usize> {
        if !self.can_write {
            return Err(KernelError::InvalidValue);
        }
        self.do_write(async { Ok(self.chan.buf.splice_from(kbuf, count).await) })
            .await
    }
}

pub async fn sys_pipe2(ctx: &ProcessCtx, fds: TUA<[Fd; 2]>, flags: u32) -> Result<usize> {
    let flags = OpenFlags::from_bits_retain(flags);
    let chan = Arc::new(PipeChan {
        buf: KPipe::new()?,
        counts: CondVar::new(FifoCounts {
            readers: 1,
            writers: 1,
        }),
    });
    let reader = PipeEnd {
        chan: chan.clone(),
        fifo_key: None,
        can_read: true,
        can_write: false,
    };
    let writer = PipeEnd {
        chan,
        fifo_key: None,
        can_read: false,
        can_write: true,
    };
    let (read_fd, write_fd) = {
        static INODE_ID: AtomicU64 = AtomicU64::new(0);
        let mut fdt = ctx.task().fd_table.lock_save_irq();
        let inode = {
            let creds = ctx.task().creds.lock_save_irq();
            Arc::new(PipeInode {
                id: InodeId::from_fsid_and_inodeid(0xf, INODE_ID.fetch_add(1, Ordering::Relaxed)),
                time: date(),
                uid: creds.uid(),
                gid: creds.gid(),
            })
        };
        let sf = flags & !(OpenFlags::O_CLOEXEC | OpenFlags::O_ACCMODE);
        let (mut rf, mut wf) = (
            OpenFile::new(Box::new(reader), sf | OpenFlags::O_RDONLY),
            OpenFile::new(Box::new(writer), sf | OpenFlags::O_WRONLY),
        );
        rf.update(inode.clone(), PathBuf::new());
        wf.update(inode, PathBuf::new());
        let ff = if flags.contains(OpenFlags::O_CLOEXEC) {
            FdFlags::CLOEXEC
        } else {
            FdFlags::empty()
        };
        let rfd = fdt.insert_with_flags(Arc::new(rf), ff)?;
        let wfd = match fdt.insert_with_flags(Arc::new(wf), ff) {
            Ok(fd) => fd,
            Err(e) => {
                fdt.remove(rfd);
                return Err(e);
            }
        };
        (rfd, wfd)
    };
    if let Err(e) = copy_to_user(fds, [read_fd as _, write_fd as _]).await {
        let mut fdt = ctx.task().fd_table.lock_save_irq();
        fdt.remove(read_fd);
        fdt.remove(write_fd);
        return Err(e);
    }
    Ok(0)
}

async fn apply_pipe_open(
    chan: Arc<PipeChan>,
    fifo_key: Option<(u64, u64)>,
    can_read: bool,
    can_write: bool,
    action: FifoOpenAction,
) -> Result<Box<dyn FileOps>> {
    let end = PipeEnd {
        chan: chan.clone(),
        fifo_key,
        can_read,
        can_write,
    };
    let wait_res = match action {
        FifoOpenAction::WaitWriter => Some(
            chan.counts
                .wait_until(|c| (c.writers > 0).then_some(()))
                .interruptable()
                .await,
        ),
        FifoOpenAction::WaitReader => Some(
            chan.counts
                .wait_until(|c| (c.readers > 0).then_some(()))
                .interruptable()
                .await,
        ),
        _ => None,
    };
    if matches!(wait_res, Some(InterruptResult::Interrupted)) {
        return Err(KernelError::Interrupted);
    }
    Ok(Box::new(end))
}

fn try_open_chan(
    c: &PipeChan,
    can_read: bool,
    can_write: bool,
    nonblock: bool,
) -> Result<FifoOpenAction> {
    let mut action = FifoOpenAction::Ready;
    c.counts.update(|cnt| {
        action = try_open_fifo(cnt, can_read, can_write, nonblock);
        if action == FifoOpenAction::NoReaderEnxio {
            WakeupType::None
        } else {
            WakeupType::All
        }
    });
    if action == FifoOpenAction::NoReaderEnxio {
        return Err(FsError::NoDeviceOrAddress.into());
    }
    Ok(action)
}

pub(crate) async fn open_pipe_chan(
    key: Option<(u64, u64)>,
    existing: Option<Arc<PipeChan>>,
    flags: OpenFlags,
) -> Result<Box<dyn FileOps>> {
    let acc = flags & OpenFlags::O_ACCMODE;
    let (can_read, can_write) = (acc != OpenFlags::O_WRONLY, acc != OpenFlags::O_RDONLY);
    let nonblock = flags.contains(OpenFlags::O_NONBLOCK);
    let (chan, action) = if let Some(c) = existing {
        let a = try_open_chan(&c, can_read, can_write, nonblock)?;
        (c, a)
    } else {
        let k = key.ok_or(FsError::NoDeviceOrAddress)?;
        let mut map = FIFOS.lock_save_irq();
        let (c, inserted) = if let Some(found) = map.get(&k) {
            (found.clone(), false)
        } else {
            if map.len() >= MAX_NAMED_FIFOS {
                map.retain(|_, v| {
                    let mut idle = false;
                    v.counts.update(|c| {
                        idle = c.readers == 0 && c.writers == 0;
                        WakeupType::None
                    });
                    !idle
                });
                if map.len() >= MAX_NAMED_FIFOS {
                    return Err(KernelError::NoSpace);
                }
            }
            (
                Arc::new(PipeChan {
                    buf: KPipe::new()?,
                    counts: CondVar::new(FifoCounts::default()),
                }),
                true,
            )
        };
        let a = try_open_chan(&c, can_read, can_write, nonblock)?;
        if inserted {
            map.insert(k, c.clone());
        }
        (c, a)
    };
    apply_pipe_open(chan, key, can_read, can_write, action).await
}
