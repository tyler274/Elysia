use crate::fs::syscalls::at::{AtFlags, resolve_at_start_node, resolve_path_flags_with_mnt};
use crate::fs::{VFS, xattr_fallback};
use crate::memory::uaccess::{copy_from_user_slice, copy_to_user_slice, cstr::UserCStr};
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;
use alloc::sync::Arc;
use core::ffi::c_char;
use elysia_lib::error::{FsError, KernelError, Result};
use elysia_lib::fs::{Inode, path::Path};
use elysia_lib::memory::address::{TUA, UA};
use elysia_lib::proc::caps::CapabilitiesFlags;
use xattr::*;

pub(super) const fn map_xattr_err(err: XattrError) -> KernelError {
    match err {
        XattrError::InvalidValue => KernelError::InvalidValue,
        XattrError::RangeError => KernelError::RangeError,
        XattrError::PermissionDenied => KernelError::NotPermitted,
        XattrError::InvalidNamespace => KernelError::OpNotSupported,
    }
}

async fn getxattr(node: Arc<dyn Inode>, name: &str, ua: UA, size: usize) -> Result<usize> {
    let value = match node.getxattr(name).await {
        Ok(v) => v,
        Err(KernelError::NotSupported) => match xattr_fallback::getxattr(node.id(), name) {
            Ok(v) => v,
            Err(KernelError::Fs(FsError::NotFound)) => return Ok(xattr_fallback::ENODATA_RET),
            Err(e) => return Err(e),
        },
        Err(KernelError::Fs(FsError::NotFound)) => return Ok(xattr_fallback::ENODATA_RET),
        Err(e) => return Err(e),
    };
    if size == 0 {
        return Ok(value.len());
    }
    if size < value.len() {
        Err(KernelError::RangeError)
    } else {
        copy_to_user_slice(&value, ua).await?;
        Ok(value.len())
    }
}

pub(super) async fn resolve_xattr_path_with_mnt(
    ctx: &ProcessCtx,
    path: TUA<c_char>,
    name: TUA<c_char>,
    nofollow: bool,
) -> Result<(Arc<dyn Inode>, alloc::string::String, u64)> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let (mut pbuf, mut nbuf) = ([0u8; 1024], [0u8; 1024]);
    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut pbuf).await?);
    let task = ctx.shared().clone();
    let base = VFS::path_base(path, &task);
    let start_mnt = if path.is_absolute() {
        mount::ROOT_MOUNT_ID
    } else {
        let cwd = alloc::string::String::from(task.fs.cwd_path().as_str());
        VFS.resolve_start_mnt(Some(&cwd), &task).await
    };
    let (node, mnt_id) = VFS
        .resolve_path_with_mnt_from(path, base, !nofollow, start_mnt, &task)
        .await?;
    let n = UserCStr::from_ptr(name).copy_from_user(&mut nbuf).await?;
    Ok((node, n.into(), mnt_id))
}

pub(super) async fn resolve_xattr_path(
    ctx: &ProcessCtx,
    path: TUA<c_char>,
    name: TUA<c_char>,
    nofollow: bool,
) -> Result<(Arc<dyn Inode>, alloc::string::String)> {
    resolve_xattr_path_with_mnt(ctx, path, name, nofollow)
        .await
        .map(|(node, n, _)| (node, n))
}

async fn getxattr_path(
    ctx: &ProcessCtx,
    path: TUA<c_char>,
    name: TUA<c_char>,
    value: UA,
    size: usize,
    nofollow: bool,
) -> Result<usize> {
    let (node, n) = resolve_xattr_path(ctx, path, name, nofollow).await?;
    getxattr(node, &n, value, size).await
}

pub async fn sys_getxattr(
    ctx: &ProcessCtx,
    path: TUA<c_char>,
    name: TUA<c_char>,
    value: UA,
    size: usize,
) -> Result<usize> {
    getxattr_path(ctx, path, name, value, size, false).await
}

pub async fn sys_lgetxattr(
    ctx: &ProcessCtx,
    path: TUA<c_char>,
    name: TUA<c_char>,
    value: UA,
    size: usize,
) -> Result<usize> {
    getxattr_path(ctx, path, name, value, size, true).await
}

pub(super) fn fd_inode_with_mnt(ctx: &ProcessCtx, fd: Fd) -> Result<(Arc<dyn Inode>, u64)> {
    let file = ctx
        .shared()
        .fd_table
        .shared()
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;
    Ok((
        file.inode().ok_or(KernelError::OpNotSupported)?,
        file.mnt_id(),
    ))
}

pub(super) fn fd_inode(ctx: &ProcessCtx, fd: Fd) -> Result<Arc<dyn Inode>> {
    fd_inode_with_mnt(ctx, fd).map(|(inode, _)| inode)
}

pub async fn sys_fgetxattr(
    ctx: &ProcessCtx,
    fd: Fd,
    name: TUA<c_char>,
    value: UA,
    size: usize,
) -> Result<usize> {
    let mut buf = [0u8; 1024];
    getxattr(
        fd_inode(ctx, fd)?,
        UserCStr::from_ptr(name).copy_from_user(&mut buf).await?,
        value,
        size,
    )
    .await
}

/// Shared decoder + access check for `getxattrat` and `setxattrat`.
pub(super) async fn prepare_xattrat_with_mnt(
    ctx: &ProcessCtx,
    a: [usize; 6],
    is_set: bool,
) -> Result<(Arc<dyn Inode>, u64, alloc::string::String, UA, usize, i32)> {
    let (dirfd, path, at_flags, name, uargs, size) = (
        Fd::from(a[0] as u64),
        TUA::<c_char>::from_value(a[1]),
        a[2] as u32,
        TUA::<c_char>::from_value(a[3]),
        UA::from_value(a[4]),
        a[5],
    );
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    if size < XATTR_ARGS_SIZE_VER0 {
        return Err(KernelError::InvalidValue);
    }
    if size > XATTR_ARGS_MAX_SIZE {
        return Err(KernelError::TooLarge);
    }
    let mut raw = [0u8; XATTR_ARGS_MAX_SIZE];
    copy_from_user_slice(uargs, &mut raw[..size]).await?;
    let (vptr, vsize, xflags) =
        decode_xattr_args(&raw[..size], at_flags, is_set).map_err(map_xattr_err)?;
    let (mut pbuf, mut nbuf) = ([0u8; 1024], [0u8; 1024]);
    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut pbuf).await?);
    let name = UserCStr::from_ptr(name).copy_from_user(&mut nbuf).await?;
    let task = ctx.shared().clone();
    let has_cap = task
        .creds
        .lock_save_irq()
        .caps()
        .is_capable(CapabilitiesFlags::CAP_SYS_ADMIN);
    validate_xattr_access(name, has_cap, is_set).map_err(map_xattr_err)?;
    let flags = AtFlags::from_bits_truncate(at_flags as i32);
    let start = resolve_at_start_node(ctx, dirfd, path, flags).await?;
    let (node, mnt_id) = resolve_path_flags_with_mnt(dirfd, path, start, &task, flags).await?;
    Ok((
        node,
        mnt_id,
        name.into(),
        UA::from_value(vptr as usize),
        vsize as usize,
        xflags as i32,
    ))
}

pub(super) async fn prepare_xattrat(
    ctx: &ProcessCtx,
    a: [usize; 6],
    is_set: bool,
) -> Result<(Arc<dyn Inode>, alloc::string::String, UA, usize, i32)> {
    prepare_xattrat_with_mnt(ctx, a, is_set)
        .await
        .map(|(node, _, name, ua, vsz, xf)| (node, name, ua, vsz, xf))
}

/// Linux `getxattrat(2)` syscall handler (x86_64/arm64 nr=464).
pub async fn sys_getxattrat(ctx: &ProcessCtx, a: [usize; 6]) -> Result<usize> {
    let (node, name, ua, vsz, _) = prepare_xattrat(ctx, a, false).await?;
    getxattr(node, &name, ua, vsz).await
}
