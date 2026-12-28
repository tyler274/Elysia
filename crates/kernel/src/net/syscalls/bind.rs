use crate::net::{SocketLen, parse_sockaddr};
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;
use elysia_lib::error::KernelError;
use elysia_lib::fs::path::Path;
use elysia_lib::memory::address::UA;

pub async fn sys_bind(
    ctx: &ProcessCtx,
    fd: Fd,
    addr: UA,
    addrlen: SocketLen,
) -> elysia_lib::error::Result<usize> {
    let task = ctx.shared();
    crate::process::capsicum::check_global(&task.process)?;
    let file = super::sock_file(ctx, fd)?;
    let addr = parse_sockaddr(addr, addrlen).await?;
    let vfs_path = match &addr {
        crate::net::SockAddr::Un(saun) => {
            net_unix::extract_unix_vfs_path(&saun.path).map(alloc::string::ToString::to_string)
        }
        _ => None,
    };
    let created = if let Some(ref p) = vfs_path {
        let path = Path::new(p);
        match crate::fs::VFS.create_socket(path, task).await {
            Ok(id) => Some(id),
            Err(KernelError::NotSupported) => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    let bind_res = {
        let (ops, _ctx) = &mut *file.lock().await;
        ops.as_socket()
            .ok_or(KernelError::NotASocket)?
            .bind(addr)
            .await
    };
    if let Err(e) = bind_res {
        if created.is_some()
            && let Some(ref p) = vfs_path
        {
            let path = Path::new(p);
            let root = crate::fs::VFS::path_base(path, task);
            let _ = crate::fs::VFS.unlink(path, root, false, task).await;
        }
        return Err(e);
    }
    if let (Some(id), Some(p)) = (created, vfs_path) {
        crate::net::unix::bind_inode(id, &p);
    }
    Ok(0)
}
