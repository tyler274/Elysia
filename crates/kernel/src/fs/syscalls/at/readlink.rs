use crate::{
    fs::{
        VFS,
        syscalls::at::{AtFlags, resolve_at_start_node},
    },
    memory::uaccess::{copy_to_user_slice, cstr::UserCStr},
    process::fd_table::Fd,
    sched::syscall_ctx::ProcessCtx,
};
use alloc::sync::Arc;
use core::{cmp::min, ffi::c_char};
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::{FileType, Inode, path::Path},
    memory::address::{TUA, UA},
};
use security::capsicum::Rights;

async fn read_symlink_target(inode: Arc<dyn Inode>, buf: UA, size: usize) -> Result<usize> {
    let attr = inode.getattr().await?;
    if attr.file_type != FileType::Symlink {
        return Err(FsError::InvalidInput.into());
    }
    let target = inode.readlink().await?;
    let bytes = target.as_str().as_bytes();
    let len = min(bytes.len(), size);
    copy_to_user_slice(&bytes[..len], buf).await?;
    Ok(len)
}

pub async fn sys_readlinkat(
    ctx: &ProcessCtx,
    dirfd: Fd,
    path: TUA<c_char>,
    buf: UA,
    size: usize,
) -> Result<usize> {
    let mut path_buf = [0; 1024];

    let task = ctx.shared().clone();
    let path = Path::new(
        UserCStr::from_ptr(path)
            .copy_from_user(&mut path_buf)
            .await?,
    );

    if path.as_str().is_empty() {
        let cap_mode = crate::process::capsicum::mode(&task.process).is_on();
        if cap_mode && dirfd.is_atcwd() {
            return Err(KernelError::CapMode);
        }
        if dirfd.is_atcwd() {
            return Err(FsError::InvalidInput.into());
        }
        let file = if cap_mode {
            task.fd_table
                .shared()
                .lock_save_irq()
                .get_checked(dirfd, Rights::FSTAT)?
        } else {
            task.fd_table
                .shared()
                .lock_save_irq()
                .get(dirfd)
                .ok_or(KernelError::BadFd)?
        };
        let inode = file.inode().ok_or(KernelError::NotSupported)?;
        return read_symlink_target(inode, buf, size).await;
    }

    let start = resolve_at_start_node(ctx, dirfd, path, AtFlags::empty()).await?;
    let name = path.file_name().ok_or(FsError::InvalidInput)?;

    let parent = if let Some(p) = path.parent() {
        VFS.resolve_path(p, start.clone(), &task).await?
    } else {
        start
    };

    let inode = parent.lookup(name).await?;
    read_symlink_target(inode, buf, size).await
}
