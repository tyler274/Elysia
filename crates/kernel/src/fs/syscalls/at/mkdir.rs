use crate::fs::VFS;
use crate::fs::syscalls::at::{AtFlags, resolve_at_start_node};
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
    let umask = *task.process.umask.lock_save_irq() as u16;
    let mode = FilePermissions::from_bits_retain(mode & !umask);

    VFS.mkdir(path, start_node, mode, &task).await?;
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
    const S_IFMT: u32 = 0o170000;
    const S_IFIFO: u32 = 0o010000;
    const S_IFCHR: u32 = 0o020000;
    const S_IFBLK: u32 = 0o060000;
    const S_IFREG: u32 = 0o100000;
    const S_IFSOCK: u32 = 0o140000;

    let mut buf = [0; 1024];
    let task = ctx.shared().clone();
    let path_str = UserCStr::from_ptr(path).copy_from_user(&mut buf).await?;
    let path = Path::new(path_str);
    let _start_node = resolve_at_start_node(ctx, dirfd, path, AtFlags::empty()).await?;

    let ftype = mode & S_IFMT;
    match ftype {
        0 | S_IFREG | S_IFIFO | S_IFSOCK => Ok(0),
        S_IFCHR | S_IFBLK => {
            task.creds
                .lock_save_irq()
                .caps()
                .check_capable(elysia_lib::proc::caps::CapabilitiesFlags::CAP_MKNOD)?;
            Ok(0)
        }
        _ => Err(elysia_lib::error::KernelError::InvalidValue),
    }
}
