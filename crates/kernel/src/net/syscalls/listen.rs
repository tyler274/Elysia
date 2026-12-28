use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;
use elysia_lib::error::KernelError;

pub async fn sys_listen(
    ctx: &ProcessCtx,
    fd: Fd,
    backlog: i32,
) -> elysia_lib::error::Result<usize> {
    let file = super::sock_file(ctx, fd)?;

    let (ops, _ctx) = &mut *file.lock().await;

    ops.as_socket()
        .ok_or(KernelError::NotASocket)?
        .listen(backlog)
        .await?;
    Ok(0)
}
