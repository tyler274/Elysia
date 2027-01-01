use super::reply_opt;
use crate::memory::uaccess::copy_from_user;
use crate::net::SocketLen;
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;
use elysia_lib::error::KernelError;
use elysia_lib::memory::address::{TUA, UA};
use net_sockopt::decode_recv_flags;

pub async fn sys_recvfrom(
    ctx: &ProcessCtx,
    fd: Fd,
    buf: UA,
    len: usize,
    flags: i32,
    addr: UA,
    addrlen: TUA<SocketLen>,
) -> elysia_lib::error::Result<usize> {
    let file = ctx
        .shared()
        .fd_table
        .shared()
        .lock_save_irq()
        .get_checked(fd, security::capsicum::Rights::READ)?;
    let (flags, has_unknown) = decode_recv_flags(flags);
    if has_unknown {
        log::warn!("sys_recvfrom: unknown flag bits ignored: {flags:?}");
    }

    let (ops, ctx) = &mut *file.lock().await;
    let socket = ops.as_socket().ok_or(KernelError::NotASocket)?;
    if !addr.is_null() && addrlen.is_null() {
        return Err(KernelError::InvalidValue);
    }
    // `addr` is an output buffer in recvfrom(2); userspace may leave it uninitialized.
    let rcvtimeo = ctx.rcvtimeo;
    let (message_len, recv_addr) =
        super::run_with_timeout(rcvtimeo, socket.recvfrom(ctx, buf, len, flags, None)).await?;
    if let Some(recv_addr) = recv_addr
        && !addr.is_null()
    {
        let addrlen_val = copy_from_user(addrlen).await? as usize;
        let bytes = recv_addr.to_bytes();
        reply_opt(&bytes, addrlen_val, addr, addrlen, bytes.len()).await?;
    }
    Ok(message_len)
}
