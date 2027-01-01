use super::fops::FileOps;
use crate::{
    process::fd_table::select::PollFlags,
    sync::{AsyncMutexGuard, Mutex, SpinLock},
};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    future,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    task::Poll,
};
use elysia_lib::{
    error::Result,
    fs::{FileType, Inode, OpenFlags, path::Path, pathbuf::PathBuf},
    sync::waker_set::WakerSet,
};
use epoll::EpollTable;

static NEXT_OPEN_FILE_ID: AtomicU64 = AtomicU64::new(1);

pub struct FileCtx {
    pub flags: OpenFlags,
    pub pos: u64,
    pub rcvtimeo: net_sockopt::SockTimeval,
    pub sndtimeo: net_sockopt::SockTimeval,
}

impl FileCtx {
    pub fn new(flags: OpenFlags) -> Self {
        Self {
            flags,
            pos: 0,
            rcvtimeo: net_sockopt::SockTimeval::ZERO,
            sndtimeo: net_sockopt::SockTimeval::ZERO,
        }
    }
}

pub struct OpenFile {
    id: u64,
    has_flock: AtomicBool,
    has_ofd_lock: AtomicBool,
    epoll_watches: Option<Arc<SpinLock<EpollTable<Arc<OpenFile>>>>>,
    epoll_change_wakers: Option<Arc<SpinLock<WakerSet>>>,
    file_type: FileType,
    inode: Option<Arc<dyn Inode>>,
    path: Option<PathBuf>,
    mnt_id: u64,
    state: Mutex<(Box<dyn FileOps>, FileCtx)>,
}

impl OpenFile {
    pub fn new(mut ops: Box<dyn FileOps>, flags: OpenFlags) -> Self {
        let file_type = if ops.is_pipe() {
            FileType::Fifo
        } else if ops.as_socket().is_some() {
            FileType::Socket
        } else {
            FileType::File
        };
        let epoll_watches = ops.as_epoll_watches();
        let epoll_change_wakers = ops.as_epoll_change_wakers();
        Self {
            id: NEXT_OPEN_FILE_ID.fetch_add(1, Ordering::Relaxed),
            has_flock: AtomicBool::new(false),
            has_ofd_lock: AtomicBool::new(false),
            epoll_watches,
            epoll_change_wakers,
            file_type,
            state: Mutex::new((ops, FileCtx::new(flags))),
            inode: None,
            path: None,
            mnt_id: mount::ROOT_MOUNT_ID,
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn epoll_watches(&self) -> Option<&Arc<SpinLock<EpollTable<Arc<OpenFile>>>>> {
        self.epoll_watches.as_ref()
    }

    pub fn epoll_change_wakers(&self) -> Option<&Arc<SpinLock<WakerSet>>> {
        self.epoll_change_wakers.as_ref()
    }

    pub fn mark_flock_held(&self) {
        self.has_flock.store(true, Ordering::Release);
    }

    pub fn clear_flock_held(&self) {
        self.has_flock.store(false, Ordering::Release);
    }

    pub fn mark_ofd_lock_held(&self) {
        self.has_ofd_lock.store(true, Ordering::Release);
    }

    pub fn update(&mut self, inode: Arc<dyn Inode>, path: PathBuf) {
        self.inode = Some(inode);
        self.path = Some(path);
    }

    /// Attaches an inode for a kernel-created file with no pathname.
    pub fn set_inode(&mut self, inode: Arc<dyn Inode>) {
        self.inode = Some(inode);
    }

    /// Updates the stored absolute pathname for `/proc/<pid>/fd/<n>` readlink.
    pub fn set_path(&mut self, path: PathBuf) {
        self.path = Some(path);
    }

    /// Records the mount ID on which this file descriptor was resolved.
    pub fn set_mnt_id(&mut self, mnt_id: u64) {
        self.mnt_id = mnt_id;
    }

    /// Returns the mount ID on which this file descriptor was resolved.
    pub fn mnt_id(&self) -> u64 {
        self.mnt_id
    }

    pub fn inode(&self) -> Option<Arc<dyn Inode>> {
        self.inode.clone()
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub async fn flags(&self) -> OpenFlags {
        self.state.lock().await.1.flags
    }

    pub async fn set_status_flags(&self, flags: OpenFlags) {
        // F_SETFL changes supported mutable status bits only. In particular,
        // retain the access mode and PIDFD_THREAD (O_EXCL); O_LARGEFILE added
        // by musl is an immutable open flag, not an invalid status request.
        let mutable = OpenFlags::O_APPEND | OpenFlags::O_NONBLOCK;
        let mut state = self.state.lock().await;
        let merged =
            open_flags::merge_status_flags(state.1.flags.bits(), flags.bits(), mutable.bits());
        state.1.flags = OpenFlags::from_bits_retain(merged);
    }

    pub async fn lock(&self) -> AsyncMutexGuard<'_, (Box<dyn FileOps>, FileCtx)> {
        self.state.lock().await
    }

    pub fn file_type(&self) -> FileType {
        self.file_type
    }

    pub async fn poll(
        &self,
        flags: PollFlags,
    ) -> impl Future<Output = Result<PollFlags>> + Send + use<> {
        self.poll_with_mode(flags, false).await
    }

    /// Non-consuming readiness poll used when probing nested `epoll` descriptors.
    pub async fn poll_peek(
        &self,
        flags: PollFlags,
    ) -> impl Future<Output = Result<PollFlags>> + Send + use<> {
        self.poll_with_mode(flags, true).await
    }

    pub async fn poll_edge_gens(&self) -> Option<(u64, u64)> {
        self.lock().await.0.poll_edge_gens()
    }

    async fn poll_with_mode(
        &self,
        flags: PollFlags,
        peek: bool,
    ) -> impl Future<Output = Result<PollFlags>> + Send + use<> {
        let mut futs = Vec::new();
        let mut ov;

        {
            let (ops, _) = &mut *self.lock().await;
            ov = ops.poll_override(flags);
            if ov.is_none() && pipe::poll_wants_read(flags.bits()) {
                let read_fut = if peek {
                    ops.poll_read_ready_peek()
                } else {
                    ops.poll_read_ready()
                };
                futs.push(
                    Box::pin(async move { read_fut.await.map(|_| PollFlags::POLLIN) })
                        as Pin<Box<dyn Future<Output = _> + Send>>,
                );
            }
            if ov.is_none() && pipe::poll_wants_write(flags.bits()) {
                let write_fut = ops.poll_write_ready();
                futs.push(Box::pin(async move {
                    write_fut.await.map(|_| PollFlags::POLLOUT)
                }));
            }
            if ov.is_none() && flags.contains(PollFlags::POLLPRI) {
                let pri_fut = if peek {
                    ops.poll_pri_ready_peek()
                } else {
                    ops.poll_pri_ready()
                };
                futs.push(Box::pin(async move {
                    pri_fut.await.map(|_| PollFlags::POLLPRI)
                }));
            }
        }

        future::poll_fn(move |cx| {
            if let Some(ov_fut) = ov.as_mut() {
                return ov_fut.as_mut().poll(cx);
            }
            let mut revents = PollFlags::empty();
            // Sleep until timeout/signal when `events == 0` and no override exists.
            if pipe::empty_poll_wait_pending(false, !futs.is_empty()) {
                return Poll::Pending;
            }
            for fut in futs.iter_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(flag)) => revents.insert(flag),
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => continue,
                }
            }
            if revents.is_empty() {
                Poll::Pending
            } else {
                Poll::Ready(Ok(revents))
            }
        })
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        if *self.has_flock.get_mut() {
            crate::fs::syscalls::flock::release_open_file(self.id);
        }
        if *self.has_ofd_lock.get_mut() {
            crate::fs::syscalls::flock::release_ofd_locks(self.id);
        }
    }
}
