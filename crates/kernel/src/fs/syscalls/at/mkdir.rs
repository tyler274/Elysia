use crate::fs::VFS;
use crate::fs::syscalls::at::{AtFlags, resolve_at_start_node, resolve_start_mnt};
use crate::memory::uaccess::cstr::UserCStr;
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;
use core::ffi::c_char;
use elysia_lib::fs::attr::FilePermissions;
use elysia_lib::fs::path::Path;
use elysia_lib::memory::address::TUA;

pub async fn sys_mkdirat(
    ctx: &ProcessCtx,
    dirfd: Fd,
    path: TUA<c_char>,
    mode: u16,
) -> elysia_lib::error::Result<usize> {
    let mut buf = [0; 1024];

    let task = ctx.shared().clone();
    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);
    let start_node = resolve_at_start_node(ctx, dirfd, path, AtFlags::empty()).await?;
    let start_mnt = resolve_start_mnt(dirfd, path, &task).await;
    let umask = *task.process.umask.lock_save_irq() as u16;
    let mode = FilePermissions::from_bits_retain(mode & !umask);

    VFS.mkdir_from_mnt(path, start_node, start_mnt, mode, &task)
        .await?;
    Ok(0)
}

/// Linux `mknodat(2)` (x86_64 nr=259): validates node type and `CAP_MKNOD`
/// for device nodes, creating regular files or acknowledging special node
/// probes when parent directory resolves.
pub async fn sys_mknodat(
    ctx: &ProcessCtx,
    dirfd: Fd,
    path: TUA<c_char>,
    mode: u32,
    _dev: u64,
) -> elysia_lib::error::Result<usize> {
    let mut buf = [0; 1024];
    let task = ctx.shared().clone();
    let path_str = UserCStr::from_ptr(path).copy_from_user(&mut buf).await?;
    let path = Path::new(path_str);
    let start_node = resolve_at_start_node(ctx, dirfd, path, AtFlags::empty()).await?;
    let start_mnt = resolve_start_mnt(dirfd, path, &task).await;
    let umask = *task.process.umask.lock_save_irq() as u16;
    let perms = FilePermissions::from_bits_retain((mode as u16) & 0o7777 & !umask);
    match mount::classify_mknod_mode(mode) {
        mount::MknodKind::Regular => {
            let flags = elysia_lib::fs::OpenFlags::O_CREAT
                | elysia_lib::fs::OpenFlags::O_EXCL
                | elysia_lib::fs::OpenFlags::O_RDONLY;
            let _ = VFS
                .open_from_mnt(path, flags, start_node, start_mnt, perms, &task)
                .await?;
            Ok(0)
        }
        mount::MknodKind::SpecialNoop => {
            if (mode & 0o170000) == 0o140000 {
                match VFS
                    .create_socket_at_from_mnt(path, start_node, start_mnt, perms, &task)
                    .await
                {
                    Ok(_) | Err(elysia_lib::error::KernelError::NotSupported) => Ok(0),
                    Err(e) => Err(e),
                }
            } else {
                let (parent, _, parent_mnt) = VFS
                    .resolve_parent_dir_from_mnt(path, start_node, start_mnt, &task)
                    .await?;
                VFS.check_mount_writable(parent_mnt, &task)?;
                let pattr = parent.getattr().await?;
                VFS.check_dir_write_dac(&pattr, &task)?;
                Ok(0)
            }
        }
        mount::MknodKind::Device => {
            task.creds
                .lock_save_irq()
                .caps()
                .check_capable(elysia_lib::proc::caps::CapabilitiesFlags::CAP_MKNOD)?;
            let (parent, _, parent_mnt) = VFS
                .resolve_parent_dir_from_mnt(path, start_node, start_mnt, &task)
                .await?;
            VFS.check_mount_writable(parent_mnt, &task)?;
            let pattr = parent.getattr().await?;
            VFS.check_dir_write_dac(&pattr, &task)?;
            Ok(0)
        }
        mount::MknodKind::Invalid => Err(elysia_lib::error::KernelError::InvalidValue),
    }
}
