use crate::fs::{VFS, xattr_fallback};
use crate::memory::uaccess::cstr::UserCStr;
use crate::process::{fd_table::Fd, inotify::notify_attrib};
use crate::sched::syscall_ctx::ProcessCtx;
use alloc::sync::Arc;
use core::ffi::c_char;
use elysia_lib::error::{FsError, KernelError, Result};
use elysia_lib::fs::Inode;
use elysia_lib::memory::address::TUA;

async fn removexattr(node: Arc<dyn Inode>, name: &str) -> Result<usize> {
    match node.removexattr(name).await {
        Ok(()) => {}
        Err(KernelError::NotSupported) => match xattr_fallback::removexattr(node.id(), name) {
            Ok(()) => {}
            Err(KernelError::Fs(FsError::NotFound)) => return Ok(xattr_fallback::ENODATA_RET),
            Err(e) => return Err(e),
        },
        Err(KernelError::Fs(FsError::NotFound)) => return Ok(xattr_fallback::ENODATA_RET),
        Err(e) => return Err(e),
    }
    notify_attrib(node.id()).await;
    Ok(0)
}

pub async fn sys_removexattr(
    ctx: &ProcessCtx,
    path: TUA<c_char>,
    name: TUA<c_char>,
) -> Result<usize> {
    let (node, n, mnt_id) =
        super::getxattr::resolve_xattr_path_with_mnt(ctx, path, name, false).await?;
    VFS.check_mount_writable(mnt_id, ctx.shared())?;
    removexattr(node, &n).await
}

pub async fn sys_lremovexattr(
    ctx: &ProcessCtx,
    path: TUA<c_char>,
    name: TUA<c_char>,
) -> Result<usize> {
    let (node, n, mnt_id) =
        super::getxattr::resolve_xattr_path_with_mnt(ctx, path, name, true).await?;
    VFS.check_mount_writable(mnt_id, ctx.shared())?;
    removexattr(node, &n).await
}

pub async fn sys_fremovexattr(ctx: &ProcessCtx, fd: Fd, name: TUA<c_char>) -> Result<usize> {
    let mut buf = [0; 1024];
    let (node, mnt_id) = super::getxattr::fd_inode_with_mnt(ctx, fd)?;
    VFS.check_mount_writable(mnt_id, ctx.shared())?;
    removexattr(
        node,
        UserCStr::from_ptr(name).copy_from_user(&mut buf).await?,
    )
    .await
}
