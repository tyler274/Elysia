use crate::fs::VFS;
use crate::fs::syscalls::getxattr::{
    fd_inode_with_mnt, map_xattr_err, prepare_xattrat_with_mnt, resolve_xattr_path_with_mnt,
};
use crate::fs::xattr_fallback;
use crate::memory::uaccess::{copy_from_user_slice, cstr::UserCStr};
use crate::process::{fd_table::Fd, inotify::notify_attrib};
use crate::sched::syscall_ctx::ProcessCtx;
use alloc::{sync::Arc, vec};
use core::ffi::c_char;
use elysia_lib::error::{FsError, KernelError, Result};
use elysia_lib::fs::Inode;
use elysia_lib::memory::address::{TUA, UA};
pub use xattr::SetXattrFlags;
use xattr::validate_setxattr_request;

async fn setxattr(
    node: Arc<dyn Inode>,
    name: &str,
    value: UA,
    size: usize,
    flags: i32,
) -> Result<usize> {
    let flags = validate_setxattr_request(name.len(), size, flags).map_err(map_xattr_err)?;
    let mut value_vec = vec![0u8; size];
    if size > 0 {
        copy_from_user_slice(value, &mut value_vec[..]).await?;
    }
    let (create, replace) = (
        flags.contains(SetXattrFlags::CREATE),
        flags.contains(SetXattrFlags::REPLACE),
    );
    match node.setxattr(name, &value_vec, create, replace).await {
        Ok(()) => {}
        Err(KernelError::NotSupported) => {
            match xattr_fallback::setxattr(node.id(), name, &value_vec, create, replace) {
                Ok(()) => {}
                Err(KernelError::Fs(FsError::NotFound)) => return Ok(xattr_fallback::ENODATA_RET),
                Err(e) => return Err(e),
            }
        }
        Err(KernelError::Fs(FsError::NotFound)) => return Ok(xattr_fallback::ENODATA_RET),
        Err(e) => return Err(e),
    }
    notify_attrib(node.id()).await;
    Ok(0)
}

async fn setxattr_path(
    ctx: &ProcessCtx,
    path: TUA<c_char>,
    name: TUA<c_char>,
    value: UA,
    size: usize,
    flags: i32,
    nofollow: bool,
) -> Result<usize> {
    let (node, n, mnt_id) = resolve_xattr_path_with_mnt(ctx, path, name, nofollow).await?;
    VFS.check_mount_writable(mnt_id, ctx.shared())?;
    setxattr(node, &n, value, size, flags).await
}

pub async fn sys_setxattr(
    ctx: &ProcessCtx,
    path: TUA<c_char>,
    name: TUA<c_char>,
    value: UA,
    size: usize,
    flags: i32,
) -> Result<usize> {
    setxattr_path(ctx, path, name, value, size, flags, false).await
}

pub async fn sys_lsetxattr(
    ctx: &ProcessCtx,
    path: TUA<c_char>,
    name: TUA<c_char>,
    value: UA,
    size: usize,
    flags: i32,
) -> Result<usize> {
    setxattr_path(ctx, path, name, value, size, flags, true).await
}

pub async fn sys_fsetxattr(
    ctx: &ProcessCtx,
    fd: Fd,
    name: TUA<c_char>,
    value: UA,
    size: usize,
    flags: i32,
) -> Result<usize> {
    let mut buf = [0u8; 1024];
    let (node, mnt_id) = fd_inode_with_mnt(ctx, fd)?;
    VFS.check_mount_writable(mnt_id, ctx.shared())?;
    setxattr(
        node,
        UserCStr::from_ptr(name).copy_from_user(&mut buf).await?,
        value,
        size,
        flags,
    )
    .await
}

/// Linux `setxattrat(2)` syscall handler (x86_64/arm64 nr=463).
pub async fn sys_setxattrat(ctx: &ProcessCtx, a: [usize; 6]) -> Result<usize> {
    let (node, mnt_id, name, ua, vsz, xf) = prepare_xattrat_with_mnt(ctx, a, true).await?;
    VFS.check_mount_writable(mnt_id, ctx.shared())?;
    setxattr(node, &name, ua, vsz, xf).await
}
