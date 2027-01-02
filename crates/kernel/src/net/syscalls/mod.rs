pub mod accept;
pub mod bind;
pub mod connect;
pub mod listen;
pub mod msg;
pub mod recv;
pub mod send;
pub mod shutdown;
pub mod socket;
pub mod sockopt;

use crate::{
    fs::open_file::OpenFile,
    process::fd_table::{Fd, FdFlags},
    sched::syscall_ctx::ProcessCtx,
};
use alloc::sync::Arc;
use elysia_lib::{
    error::{KernelError, Result},
    fs::OpenFlags,
};

pub(super) fn sock_file(ctx: &ProcessCtx, fd: Fd) -> Result<Arc<OpenFile>> {
    ctx.shared()
        .fd_table
        .shared()
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)
}

pub(super) fn sock_flags(cloexec: bool, nonblock: bool) -> (OpenFlags, FdFlags) {
    (
        if nonblock {
            OpenFlags::O_RDWR | OpenFlags::O_NONBLOCK
        } else {
            OpenFlags::O_RDWR
        },
        if cloexec {
            FdFlags::CLOEXEC
        } else {
            FdFlags::empty()
        },
    )
}

pub(super) async fn read_socklen(
    ptr: elysia_lib::memory::address::TUA<crate::net::SocketLen>,
) -> Result<usize> {
    let raw = crate::memory::uaccess::copy_from_user(ptr).await?;
    net_sockopt::tcp_liveness::validate_socklen_u32(raw).map_err(|_| KernelError::InvalidValue)
}

pub(super) async fn reply_opt(
    bytes: &[u8],
    req_len: usize,
    dst: elysia_lib::memory::address::UA,
    len_ptr: elysia_lib::memory::address::TUA<crate::net::SocketLen>,
    out_len: usize,
) -> Result<usize> {
    let copy_len = net_sockopt::opt_copy_len(req_len, bytes.len());
    crate::memory::uaccess::copy_to_user_slice(&bytes[..copy_len], dst).await?;
    crate::memory::uaccess::copy_to_user(len_ptr, out_len as crate::net::SocketLen).await?;
    Ok(0)
}

pub(crate) async fn run_with_timeout<T>(
    timeout: net_sockopt::SockTimeval,
    fut: impl core::future::Future<Output = Result<T>>,
) -> Result<T> {
    let Some(duration) = timeout.to_duration() else {
        return fut.await;
    };
    let mut sleep_fut = core::pin::pin!(crate::drivers::timer::sleep(duration));
    let mut io_fut = core::pin::pin!(fut);
    core::future::poll_fn(|cx| {
        if let core::task::Poll::Ready(res) = io_fut.as_mut().poll(cx) {
            return core::task::Poll::Ready(res);
        }
        if sleep_fut.as_mut().poll(cx).is_ready() {
            return core::task::Poll::Ready(Err(KernelError::TryAgain));
        }
        core::task::Poll::Pending
    })
    .await
}
