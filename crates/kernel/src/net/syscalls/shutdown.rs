use crate::net::ShutdownHow;
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;

pub async fn sys_shutdown(ctx: &ProcessCtx, fd: Fd, how: i32) -> elysia_lib::error::Result<usize> {
    let file = super::sock_file(ctx, fd)?;

    let (ops, _ctx) = &mut *file.lock().await;

    ops.as_socket()
        .ok_or(elysia_lib::error::KernelError::NotASocket)?
        .shutdown(ShutdownHow::try_from(how)?)
        .await?;
    Ok(0)
}
