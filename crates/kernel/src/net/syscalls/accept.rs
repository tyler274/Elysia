use crate::fs::open_file::OpenFile;
use crate::memory::uaccess::{copy_from_user, copy_to_user, copy_to_user_slice};
use crate::net::SocketLen;
use crate::process::fd_table::{Fd, FdFlags};
use crate::sched::syscall_ctx::ProcessCtx;
use elysia_lib::error::KernelError;
use elysia_lib::fs::OpenFlags;
use elysia_lib::memory::address::{TUA, UA};

pub async fn sys_accept4(
    ctx: &ProcessCtx,
    fd: Fd,
    addr: UA,
    addrlen: TUA<SocketLen>,
    flags: i32,
) -> elysia_lib::error::Result<usize> {
    let allowed = socket_desc::CLOSE_ON_EXEC | socket_desc::NONBLOCK;
    if (flags & !allowed) != 0 {
        return Err(KernelError::InvalidValue);
    }
    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get_checked(fd, security::capsicum::Rights::ACCEPT)?;

    let (ops, file_ctx) = &mut *file.lock().await;
    let nonblock = file_ctx.flags.contains(OpenFlags::O_NONBLOCK);

    let (new_socket, socket_addr) = ops
        .as_socket()
        .ok_or(KernelError::NotASocket)?
        .accept_with_flags(nonblock)
        .await?;
    let new_socket = new_socket.as_file();

    let req_addrlen = if !addr.is_null() {
        if addrlen.is_null() {
            return Err(KernelError::InvalidValue);
        }
        let raw_len = copy_from_user(addrlen).await?;
        let len = net_sockopt::tcp_liveness::validate_socklen_u32(raw_len)
            .map_err(|_| KernelError::InvalidValue)?;
        Some(len)
    } else {
        None
    };

    let open_flags = if (flags & socket_desc::NONBLOCK) != 0 {
        OpenFlags::O_NONBLOCK
    } else {
        OpenFlags::empty()
    };
    let fd_flags = if (flags & socket_desc::CLOSE_ON_EXEC) != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };
    let open_file = OpenFile::new(new_socket, open_flags);
    let new_fd = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(alloc::sync::Arc::new(open_file), fd_flags)?;
    if let Some(addrlen_val) = req_addrlen {
        let bytes = socket_addr.to_bytes();
        let to_copy = bytes.len().min(addrlen_val);
        copy_to_user_slice(&bytes[..to_copy], addr).await?;
        copy_to_user(addrlen, bytes.len() as SocketLen).await?;
    }
    Ok(new_fd.as_raw() as usize)
}

pub async fn sys_accept(
    ctx: &ProcessCtx,
    fd: Fd,
    addr: UA,
    addrlen: TUA<SocketLen>,
) -> elysia_lib::error::Result<usize> {
    sys_accept4(ctx, fd, addr, addrlen, 0).await
}
