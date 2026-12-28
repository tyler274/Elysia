use crate::net::{SocketLen, parse_sockaddr};
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;
use elysia_lib::memory::address::UA;

pub async fn sys_connect(
    ctx: &ProcessCtx,
    fd: Fd,
    addr: UA,
    addrlen: SocketLen,
) -> elysia_lib::error::Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let file = super::sock_file(ctx, fd)?;

    let (ops, _ctx) = &mut *file.lock().await;
    let addr = parse_sockaddr(addr, addrlen).await?;

    ops.as_socket()
        .ok_or(elysia_lib::error::KernelError::NotASocket)?
        .connect(addr)
        .await?;
    Ok(0)
}
