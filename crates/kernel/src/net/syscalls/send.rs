use crate::net::{SocketLen, parse_sockaddr};
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;
use elysia_lib::error::Result;
use elysia_lib::memory::address::UA;
use net_sockopt::decode_send_flags;

pub async fn sys_sendto(
    ctx: &ProcessCtx,
    fd: Fd,
    buf: UA,
    len: usize,
    flags: i32,
    addr: UA,
    addrlen: SocketLen,
) -> Result<usize> {
    let file = ctx
        .shared()
        .fd_table
        .shared()
        .lock_save_irq()
        .get_checked(fd, security::capsicum::Rights::WRITE)?;
    let (flags, has_unknown) = decode_send_flags(flags);
    if has_unknown {
        log::warn!("sys_sendto: unknown flag bits ignored: {flags:?}");
    }

    let (ops, ctx) = &mut *file.lock().await;
    let socket = ops
        .as_socket()
        .ok_or(elysia_lib::error::KernelError::NotASocket)?;
    let sndtimeo = ctx.sndtimeo;
    if addr.is_null() || addrlen == 0 {
        // No destination address, use connected peer
        return super::run_with_timeout(sndtimeo, socket.send(ctx, buf, len, flags)).await;
    }
    let addr = parse_sockaddr(addr, addrlen).await?;
    super::run_with_timeout(sndtimeo, socket.sendto(ctx, buf, len, flags, addr)).await
}
