use core::ffi::c_char;

use crate::{
    fs::{VFS, syscalls::chmod::clear_suid_sgid_if_needed},
    memory::uaccess::cstr::UserCStr,
    process::fd_table::Fd,
    sched::syscall_ctx::ProcessCtx,
};
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::{FileType, OpenFlags, attr::FilePermissions, path::Path},
    memory::address::TUA,
};

pub async fn sys_truncate(ctx: &ProcessCtx, path: TUA<c_char>, new_size: usize) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let mut buf = [0; 1024];

    let task = ctx.shared().clone();
    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);

    let root = task.fs.root_inode();
    let file = VFS
        .open(
            path,
            OpenFlags::O_WRONLY,
            root,
            FilePermissions::empty(),
            &task,
        )
        .await?;

    {
        let (ops, fctx) = &mut *file.lock().await;
        ops.truncate(fctx, new_size).await?;
    }
    if let Some(inode) = file.inode() {
        clear_suid_sgid_if_needed(&task, &inode).await;
    }
    Ok(0)
}

pub async fn sys_ftruncate(ctx: &ProcessCtx, fd: Fd, new_size: usize) -> Result<usize> {
    let task = ctx.shared().clone();
    let fd = task
        .fd_table
        .shared()
        .lock_save_irq()
        .get_checked(fd, security::capsicum::Rights::WRITE)?;
    VFS.check_mount_writable(fd.mnt_id(), &task)?;

    {
        let (ops, fctx) = &mut *fd.lock().await;
        ops.truncate(fctx, new_size).await?;
    }
    if let Some(inode) = fd.inode() {
        clear_suid_sgid_if_needed(&task, &inode).await;
    }
    Ok(0)
}

async fn zero_inode_range(
    inode: &alloc::sync::Arc<dyn elysia_lib::fs::Inode>,
    start: u64,
    end: u64,
) -> Result<()> {
    static ZEROS: [u8; 4096] = [0u8; 4096];
    let mut off = start;
    while off < end {
        let chunk = ((end - off) as usize).min(ZEROS.len());
        let w = inode.write_at(off, &ZEROS[..chunk]).await?;
        if w == 0 {
            return Err(KernelError::NoSpace);
        }
        off = off.saturating_add(w as u64);
    }
    Ok(())
}

pub async fn sys_fallocate(
    ctx: &ProcessCtx,
    fd: Fd,
    mode: i32,
    offset: i64,
    len: i64,
) -> Result<usize> {
    let op = copy_range::validate_fallocate(mode, offset, len).map_err(|e| match e {
        copy_range::FallocError::InvalidValue => KernelError::InvalidValue,
        copy_range::FallocError::FileTooBig => KernelError::TooLarge,
        copy_range::FallocError::NotSupported => KernelError::OpNotSupported,
    })?;
    let task = ctx.shared().clone();
    let file = task
        .fd_table
        .shared()
        .lock_save_irq()
        .get_checked(fd, security::capsicum::Rights::WRITE)?;
    if (file.flags().await.bits() & 3) == OpenFlags::O_RDONLY.bits() {
        return Err(KernelError::BadFd);
    }
    VFS.check_mount_writable(file.mnt_id(), &task)?;
    let inode = file.inode().ok_or(FsError::NoDevice)?;
    let attr = inode.getattr().await?;
    if attr.file_type == FileType::Directory {
        return Err(FsError::IsADirectory.into());
    }
    if attr.file_type != FileType::File {
        return Err(FsError::NoDevice.into());
    }
    let mut modified = false;
    if let Some(end) = op.extend_to(attr.size) {
        inode.truncate(end).await?;
        modified = true;
    }
    if let Some((start, end)) = op.zero_range(attr.size) {
        zero_inode_range(&inode, start, end).await?;
        modified = true;
    }
    if modified {
        clear_suid_sgid_if_needed(&task, &inode).await;
    }
    Ok(0)
}
