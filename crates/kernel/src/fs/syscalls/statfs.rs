use crate::fs::VFS;
use crate::memory::uaccess::{copy_to_user_slice, cstr::UserCStr};
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;
use alloc::sync::Arc;
use core::ffi::c_char;
use elysia_lib::error::{FsError, KernelError, Result};
use elysia_lib::fs::{Inode, path::Path};
use elysia_lib::memory::address::{TUA, UA};
use statfs_abi::{STATFS_SIZE_BYTES, StatFsInput, encode_statfs};

pub struct StatFs;

async fn statfs_bytes(inode: Arc<dyn Inode>) -> Result<[u8; STATFS_SIZE_BYTES]> {
    let s = VFS.get_fs(inode).await?.statfs().await?;
    Ok(encode_statfs(StatFsInput {
        magic: s.magic,
        block_size: s.block_size,
        blocks: s.blocks,
        blocks_free: s.blocks_free,
        blocks_available: s.blocks_available,
        files: s.files,
        files_free: s.files_free,
        id: s.id,
        name_length: s.name_length,
        fragment_size: s.fragment_size,
        flags: s.flags,
    }))
}

pub async fn sys_statfs(ctx: &ProcessCtx, path: TUA<c_char>, stat: TUA<StatFs>) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let mut buf = [0; 1024];
    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);
    if path.as_str().is_empty() {
        return Err(FsError::NotFound.into());
    }
    let task = ctx.shared().clone();
    let cwd = task.fs.cwd_inode();
    let inode = VFS.resolve_path(path, cwd, &task).await?;
    let bytes = statfs_bytes(inode).await?;
    copy_to_user_slice(&bytes, UA::from_value(stat.value())).await?;
    Ok(0)
}

pub async fn sys_fstatfs(ctx: &ProcessCtx, fd: Fd, stat: TUA<StatFs>) -> Result<usize> {
    let fd = ctx
        .shared()
        .fd_table
        .shared()
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;
    let inode = fd.inode().ok_or(KernelError::InvalidValue)?;
    let bytes = statfs_bytes(inode).await?;
    copy_to_user_slice(&bytes, UA::from_value(stat.value())).await?;
    Ok(0)
}
