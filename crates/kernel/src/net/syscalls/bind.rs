use crate::net::{SocketLen, parse_sockaddr};
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;
use elysia_lib::memory::address::UA;

pub async fn sys_bind(
    ctx: &ProcessCtx,
    fd: Fd,
    addr: UA,
    addrlen: SocketLen,
) -> elysia_lib::error::Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let file = super::sock_file(ctx, fd)?;

    let addr = parse_sockaddr(addr, addrlen).await?;
    let vfs_path = match &addr {
        crate::net::SockAddr::Un(saun) => {
            net_unix::extract_unix_vfs_path(&saun.path).map(alloc::string::ToString::to_string)
        }
        _ => None,
    };

    {
        let (ops, _ctx) = &mut *file.lock().await;
        ops.as_socket()
            .ok_or(elysia_lib::error::KernelError::NotASocket)?
            .bind(addr)
            .await?;
    }
    if let Some(p) = vfs_path
        && let Ok(id) = crate::fs::VFS
            .create_socket(elysia_lib::fs::path::Path::new(&p), ctx.shared())
            .await
    {
        crate::net::unix::bind_inode(id, &p);
    }
    Ok(0)
}
