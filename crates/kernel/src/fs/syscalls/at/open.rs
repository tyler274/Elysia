use crate::{
    fs::{VFS, syscalls::at::AtFlags},
    memory::uaccess::cstr::UserCStr,
    process::fd_table::Fd,
    sched::syscall_ctx::ProcessCtx,
};
use alloc::{sync::Arc, vec::Vec};
use core::ffi::c_char;
use elysia_lib::{
    error::Result,
    fs::{OpenFlags, attr::FilePermissions, path::Path, pathbuf::PathBuf},
    memory::address::TUA,
};

use super::resolve_at_start_node;

fn normalize_abs_path(base: Option<&str>, raw: &str) -> PathBuf {
    let mut parts: Vec<&str> = Vec::new();
    let seed_iter = if raw.starts_with('/') { None } else { base };
    for source in seed_iter.into_iter().chain(core::iter::once(raw)) {
        for comp in source.split('/') {
            match comp {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                seg => parts.push(seg),
            }
        }
    }
    let mut out = alloc::string::String::with_capacity(raw.len() + 16);
    if parts.is_empty() {
        out.push('/');
    } else {
        for seg in parts {
            out.push('/');
            out.push_str(seg);
        }
    }
    PathBuf::from(out)
}

pub async fn sys_openat(
    ctx: &ProcessCtx,
    dirfd: Fd,
    path: TUA<c_char>,
    flags: u32,
    mode: u16,
) -> Result<usize> {
    let mut buf = [0; 1024];

    let task = ctx.shared().clone();
    let flags = OpenFlags::from_bits_truncate(flags);
    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);
    let base_abs = if path.is_absolute() || crate::process::capsicum::mode(&task.process).is_on() {
        None
    } else if dirfd.is_atcwd() {
        Some(alloc::string::String::from(
            task.cwd.lock_save_irq().1.as_str(),
        ))
    } else {
        task.fd_table
            .lock_save_irq()
            .get(dirfd)
            .and_then(|f| f.path().map(|p| alloc::string::String::from(p.as_str())))
    };
    let start_node = resolve_at_start_node(ctx, dirfd, path, AtFlags::empty()).await?;
    let umask = *task.process.umask.lock_save_irq() as u16;
    let mode = FilePermissions::from_bits_retain(mode & !umask);

    let mut file = VFS.open(path, flags, start_node, mode, &task).await?;
    if !crate::process::capsicum::mode(&task.process).is_on()
        && let Some(of) = Arc::get_mut(&mut file)
    {
        if path.is_absolute() {
            of.set_path(normalize_abs_path(None, path.as_str()));
        } else if let Some(base) = base_abs.as_deref() {
            of.set_path(normalize_abs_path(Some(base), path.as_str()));
        }
    }

    let fd_flags = if flags.contains(OpenFlags::O_CLOEXEC) {
        crate::process::fd_table::FdFlags::CLOEXEC
    } else {
        crate::process::fd_table::FdFlags::empty()
    };
    let fd = task
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, fd_flags)?;

    Ok(fd.as_raw() as _)
}
