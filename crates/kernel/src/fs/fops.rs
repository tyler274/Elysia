use core::pin::Pin;

use alloc::boxed::Box;
use async_trait::async_trait;
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::SeekFrom,
    memory::address::UA,
};

use crate::kernel::kpipe::KPipe;

use super::{dir::OpenFileDirIter, open_file::FileCtx, syscalls::iov::IoVec};

macro_rules! process_iovec {
    ($iovecs:expr, |$addr:ident, $count:ident| $call:expr) => {
        async {
            let mut total_bytes = 0;
            for vec in $iovecs {
                if vec.iov_len == 0 {
                    continue;
                }

                let $addr = vec.iov_base;
                let $count = vec.iov_len;

                let bytes = { $call }.await?;

                total_bytes += bytes;

                if bytes != vec.iov_len {
                    break;
                }
            }

            Ok::<usize, KernelError>(total_bytes)
        }
    };
}

/// Boxed future yielding exact `poll(2)` / `epoll` readiness flags.
pub type PollFlagsFut = Pin<
    Box<dyn Future<Output = Result<crate::process::fd_table::select::PollFlags>> + 'static + Send>,
>;

#[async_trait]
pub trait FileOps: Send + Sync {
    fn as_landlock(&mut self) -> Option<&mut crate::process::landlock::RulesFile> {
        None
    }

    fn as_eventfd_handle(&self) -> Option<crate::fs::eventfd::EventFdHandle> {
        None
    }

    fn as_pty_handle(&self) -> Option<crate::console::chardev::PtyHandle> {
        None
    }

    /// Display name for `/proc/<pid>/fd` links to anonymous files. This is not
    /// a pathname: following the link uses the open file's inode instead.
    fn anonymous_name(&self) -> Option<&'static str> {
        None
    }

    /// Reads data from the current file position into `buf`.
    /// The file's cursor is advanced by the number of bytes read.
    async fn read(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        let total_bytes_read = self.readat(buf, count, ctx.pos).await?;
        ctx.pos += total_bytes_read as u64;
        Ok(total_bytes_read)
    }

    async fn readat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize>;

    /// Writes data from `buf` to the current file position.
    /// The file's cursor is advanced by the number of bytes written.
    async fn write(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        let total_bytes_written = self.writeat(buf, count, ctx.pos).await?;
        ctx.pos += total_bytes_written as u64;
        Ok(total_bytes_written)
    }

    async fn writeat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize>;

    async fn readv(&mut self, ctx: &mut FileCtx, iovecs: &[IoVec]) -> Result<usize> {
        process_iovec!(iovecs, |addr, count| self.read(ctx, addr, count)).await
    }

    async fn readvat(&mut self, iovecs: &[IoVec], offset: u64) -> Result<usize> {
        let mut total_bytes = 0usize;
        let mut cur_offset = offset;
        for vec in iovecs {
            if vec.iov_len == 0 {
                continue;
            }
            let bytes = self.readat(vec.iov_base, vec.iov_len, cur_offset).await?;
            total_bytes += bytes;
            cur_offset = cur_offset
                .checked_add(bytes as u64)
                .ok_or(KernelError::InvalidValue)?;
            if bytes != vec.iov_len {
                break;
            }
        }
        Ok(total_bytes)
    }

    async fn readdir<'a>(&'a mut self, _ctx: &'a mut FileCtx) -> Result<OpenFileDirIter<'a>> {
        Err(FsError::NotADirectory.into())
    }

    async fn writev(&mut self, ctx: &mut FileCtx, iovecs: &[IoVec]) -> Result<usize> {
        process_iovec!(iovecs, |addr, count| self.write(ctx, addr, count)).await
    }

    async fn writevat(&mut self, iovecs: &[IoVec], offset: u64) -> Result<usize> {
        let mut total_bytes = 0usize;
        let mut cur_offset = offset;
        for vec in iovecs {
            if vec.iov_len == 0 {
                continue;
            }
            let bytes = self.writeat(vec.iov_base, vec.iov_len, cur_offset).await?;
            total_bytes += bytes;
            cur_offset = cur_offset
                .checked_add(bytes as u64)
                .ok_or(KernelError::InvalidValue)?;
            if bytes != vec.iov_len {
                break;
            }
        }
        Ok(total_bytes)
    }

    /// Optional full `poll(2)`/`epoll` readiness override returning exact `PollFlags`
    /// (including `POLLHUP`/`POLLERR` and ignoring empty `events` until hangup).
    fn poll_override(
        &self,
        _events: crate::process::fd_table::select::PollFlags,
    ) -> Option<PollFlagsFut> {
        None
    }

    fn poll_edge_gens(&self) -> Option<(u64, u64)> {
        None
    }

    /// Puts the current task to sleep until a call to `read()` would no longer
    /// block.
    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        Box::pin(async { Err(KernelError::NotSupported) })
    }

    /// Puts the current task to sleep until a call to `write()` would no longer
    /// block.
    fn poll_write_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        Box::pin(async { Err(KernelError::NotSupported) })
    }

    /// Puts the current task to sleep until priority/exceptional data (`POLLPRI`)
    /// is available. Files without `POLLPRI` semantics remain pending.
    fn poll_pri_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        Box::pin(core::future::pending())
    }

    /// Non-consuming read-readiness probe used by nested `epoll` watches.
    fn poll_read_ready_peek(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        self.poll_read_ready()
    }

    /// Non-consuming priority-readiness probe used by nested `epoll` watches.
    fn poll_pri_ready_peek(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        self.poll_pri_ready()
    }

    /// Returns a handle to the inner `epoll` watch table when this file is an `epoll` fd.
    fn as_epoll_watches(
        &self,
    ) -> Option<
        alloc::sync::Arc<
            crate::sync::SpinLock<
                epoll::EpollTable<alloc::sync::Arc<crate::fs::open_file::OpenFile>>,
            >,
        >,
    > {
        None
    }

    /// Returns the waker set notified on `epoll_ctl` mutations when this file is an `epoll` fd.
    fn as_epoll_change_wakers(
        &self,
    ) -> Option<alloc::sync::Arc<crate::sync::SpinLock<elysia_lib::sync::waker_set::WakerSet>>>
    {
        None
    }

    /// Moves the file's cursor to a new position.
    /// Returns the new position from the start of the file.
    async fn seek(&mut self, _ctx: &mut FileCtx, _pos: SeekFrom) -> Result<u64> {
        Err(KernelError::NotSupported)
    }

    /// Performs a device-specific control operation.
    async fn ioctl(&mut self, _ctx: &mut FileCtx, _request: usize, _argp: usize) -> Result<usize> {
        // ENOTTY is the standard error for "ioctl not supported by this file type".
        Err(KernelError::NotATty)
    }

    /// Truncate a file to a specified length
    async fn truncate(&mut self, _ctx: &FileCtx, _new_size: usize) -> Result<()> {
        Err(KernelError::InvalidValue)
    }

    /// Flushes any pending writes to the hardware.
    async fn flush(&self, _ctx: &FileCtx) -> Result<()> {
        Ok(())
    }

    /// Called just before the final reference to the file is going to be
    /// dropped. Allows for any cleanup in an async context.
    async fn release(&mut self, _ctx: &FileCtx) -> Result<()> {
        Ok(())
    }

    fn is_pipe(&self) -> bool {
        false
    }

    fn as_pipe_end(&self) -> Option<&crate::fs::pipe::PipeEnd> {
        None
    }

    async fn splice_into(
        &mut self,
        _ctx: &mut FileCtx,
        _buf: &KPipe,
        _count: usize,
    ) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn splice_from(
        &mut self,
        _ctx: &mut FileCtx,
        _buf: &KPipe,
        _count: usize,
    ) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn as_socket(&mut self) -> Option<&mut dyn crate::net::SocketOps> {
        None
    }

    fn as_signalfd(
        &mut self,
    ) -> Option<&mut crate::process::thread_group::signal::signalfd::SignalFd> {
        None
    }

    fn as_inotify(&mut self) -> Option<&mut crate::process::inotify::Inotify> {
        None
    }

    fn as_timerfd(&mut self) -> Option<&mut crate::clock::timerfd::TimerFd> {
        None
    }

    fn as_memfd(&mut self) -> Option<&mut crate::fs::memfd::MemFd> {
        None
    }

    fn as_pidfd(&mut self) -> Option<&mut crate::process::pidfd::PidFile> {
        None
    }

    fn as_mount_fd(&mut self) -> Option<&mut dyn core::any::Any> {
        None
    }

    /// Returns `Some(Ok((backing, sub_offset)))` when a device file (e.g. DRM
    /// `/dev/dri/card0` dumb buffer) supports `MAP_SHARED` `mmap` at `offset`,
    /// `Some(Err(err))` when a device-mappable fd rejects `offset`/`len`, or
    /// `None` for non-device files.
    fn mmap_shared(
        &mut self,
        _offset: u64,
        _len: usize,
    ) -> Option<
        Result<(
            alloc::sync::Arc<crate::memory::shared_anon::SharedAnon>,
            u64,
        )>,
    > {
        None
    }
}
