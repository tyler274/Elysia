use core::ffi::c_char;

use elysia_lib::{
    error::{KernelError, Result},
    fs::{FileType, attr::FilePermissions, path::Path},
    memory::address::TUA,
    proc::{caps::CapabilitiesFlags, ids::Uid},
};
use ringbuf::Arc;

use crate::{
    fs::{
        VFS,
        syscalls::at::{AtFlags, resolve_at_start_node, resolve_path_flags_with_mnt},
    },
    memory::uaccess::cstr::UserCStr,
    process::{Task, fd_table::Fd, inotify::notify_attrib},
    sched::syscall_ctx::ProcessCtx,
};

pub fn can_chmod(task: Arc<Task>, uid: Uid) -> bool {
    let creds = task.creds.lock_save_irq();
    creds.caps().is_capable(CapabilitiesFlags::CAP_FOWNER) || creds.uid() == uid
}

async fn fchmodat_inner(
    ctx: &ProcessCtx,
    dirfd: Fd,
    path: TUA<c_char>,
    mode: u16,
    flags: AtFlags,
    reject_symlink: bool,
) -> Result<usize> {
    let mut buf = [0u8; 1024];
    let task = ctx.shared().clone();
    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);
    let start_node = resolve_at_start_node(ctx, dirfd, path, flags).await?;
    let mut mode = FilePermissions::from_bits_truncate(mode);
    let (node, mnt_id) = resolve_path_flags_with_mnt(dirfd, path, start_node, &task, flags).await?;
    VFS.check_mount_writable(mnt_id, &task)?;
    let mut attr = node.getattr().await?;
    if reject_symlink
        && flags.contains(AtFlags::AT_SYMLINK_NOFOLLOW)
        && attr.file_type == FileType::Symlink
    {
        return Err(KernelError::OpNotSupported);
    }
    if !can_chmod(task.clone(), attr.uid) {
        return Err(KernelError::NotPermitted);
    }
    {
        let creds = task.creds.lock_save_irq();
        if !creds.caps().is_capable(CapabilitiesFlags::CAP_FSETID) && creds.egid() != attr.gid {
            mode.remove(FilePermissions::S_ISGID);
        }
    }
    attr.permissions = mode;
    node.setattr(attr).await?;
    notify_attrib(node.id()).await;
    Ok(0)
}

pub async fn sys_fchmodat(
    ctx: &ProcessCtx,
    dirfd: Fd,
    path: TUA<c_char>,
    mode: u16,
    flags: i32,
) -> Result<usize> {
    fchmodat_inner(
        ctx,
        dirfd,
        path,
        mode,
        AtFlags::from_bits_retain(flags),
        false,
    )
    .await
}

pub async fn sys_fchmodat2(
    ctx: &ProcessCtx,
    d: usize,
    p: usize,
    m: usize,
    f: usize,
) -> Result<usize> {
    let f = f as i32;
    let ok = AtFlags::AT_SYMLINK_NOFOLLOW | AtFlags::AT_EMPTY_PATH;
    if (f & !ok.bits()) != 0 {
        return Err(KernelError::InvalidValue);
    }
    let af = AtFlags::from_bits_truncate(f);
    fchmodat_inner(
        ctx,
        Fd::from(d as u64),
        TUA::from_value(p),
        m as u16,
        af,
        true,
    )
    .await
}
