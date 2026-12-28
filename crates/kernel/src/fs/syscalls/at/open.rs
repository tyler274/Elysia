use super::resolve_at_start_node;
use crate::{
    fs::{VFS, dir::DirFile, open_file::OpenFile, reg::RegFile, syscalls::at::AtFlags},
    memory::uaccess::{copy_from_user_slice, cstr::UserCStr},
    process::fd_table::{Fd, FdFlags},
    sched::syscall_ctx::ProcessCtx,
};
use alloc::{borrow::ToOwned, boxed::Box, string::String, sync::Arc};
use core::ffi::c_char;
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::{FileType, OpenFlags, attr::FilePermissions, path::Path, pathbuf::PathBuf},
    memory::address::{TUA, UA},
};
use prctl::statmount_openat2::{
    MountOpenError, OPEN_HOW_MAX_SIZE, OPEN_HOW_SIZE_VER0, RESOLVE_BENEATH, RESOLVE_CACHED,
    RESOLVE_IN_ROOT, decode_open_how, normalize_abs_path, openat2_check_symlink,
    openat2_check_xdev, openat2_requires_restricted_walk, openat2_split_reversed,
    openat2_step_depth, openat2_validate_path,
};

fn fd_flags_for(flags: OpenFlags) -> FdFlags {
    if flags.contains(OpenFlags::O_CLOEXEC) {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    }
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
        Some(String::from(task.cwd.lock_save_irq().1.as_str()))
    } else {
        task.fd_table
            .lock_save_irq()
            .get(dirfd)
            .and_then(|f| f.path().map(|p| String::from(p.as_str())))
    };
    let start_node = resolve_at_start_node(ctx, dirfd, path, AtFlags::empty()).await?;
    let umask = *task.process.umask.lock_save_irq() as u16;
    let mut file = VFS
        .open(
            path,
            flags,
            start_node,
            FilePermissions::from_bits_retain(mode & !umask),
            &task,
        )
        .await?;
    if !crate::process::capsicum::mode(&task.process).is_on()
        && let Some(of) = Arc::get_mut(&mut file)
        && (path.is_absolute() || base_abs.is_some())
    {
        of.set_path(PathBuf::from(normalize_abs_path(
            base_abs.as_deref(),
            path.as_str(),
        )));
    }
    Ok(task
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, fd_flags_for(flags))?
        .as_raw() as usize)
}

const fn map_open_how_err(err: MountOpenError) -> KernelError {
    match err {
        MountOpenError::InvalidSize
        | MountOpenError::InvalidFlags
        | MountOpenError::InvalidMode => KernelError::InvalidValue,
        MountOpenError::InvalidBounds => KernelError::TooLarge,
        MountOpenError::EscapesRoot | MountOpenError::CrossDevice => {
            KernelError::Fs(FsError::CrossDevice)
        }
        MountOpenError::SymlinkDenied => KernelError::Fs(FsError::Loop),
    }
}

pub async fn sys_openat2(
    ctx: &ProcessCtx,
    dfd: usize,
    path: usize,
    uhow: usize,
    size: usize,
) -> Result<usize> {
    let (dirfd, path, uhow) = (
        Fd::from(dfd as u64),
        TUA::from_value(path),
        UA::from_value(uhow),
    );
    if size < OPEN_HOW_SIZE_VER0 {
        return Err(KernelError::InvalidValue);
    }
    if size > OPEN_HOW_MAX_SIZE {
        return Err(KernelError::TooLarge);
    }
    let mut raw = [0u8; OPEN_HOW_MAX_SIZE];
    copy_from_user_slice(uhow, &mut raw[..size]).await?;
    let (how_flags, how_mode, how_resolve) =
        decode_open_how(&raw[..size]).map_err(map_open_how_err)?;
    let mut buf = [0u8; 1024];
    let task = ctx.shared().clone();
    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);
    openat2_validate_path(path.as_str(), how_resolve).map_err(map_open_how_err)?;
    if (how_resolve & RESOLVE_CACHED) != 0 {
        return Err(KernelError::TryAgain);
    }
    let flags = OpenFlags::from_bits_truncate(how_flags as u32);
    let umask = *task.process.umask.lock_save_irq() as u16;
    let mode = FilePermissions::from_bits_retain((how_mode as u16) & !umask);
    let file = if !openat2_requires_restricted_walk(how_resolve) {
        let start = resolve_at_start_node(ctx, dirfd, path, AtFlags::empty()).await?;
        VFS.open(path, flags, start, mode, &task).await?
    } else {
        let mut cur = resolve_at_start_node(ctx, dirfd, path, AtFlags::empty()).await?;
        let start_fs = cur.id().fs_id();
        let (mut depth, mut symlinks) = (0usize, 0usize);
        let mut comps = openat2_split_reversed(path.as_str());
        while let Some(comp) = comps.pop() {
            let is_last = comps.is_empty();
            if comp == "." {
                continue;
            }
            depth = openat2_step_depth(comp == "..", false, how_resolve, depth)
                .map_err(map_open_how_err)?;
            if comp == ".." && (how_resolve & RESOLVE_IN_ROOT) != 0 && depth == 0 {
                continue;
            }
            let next = match cur.lookup(&comp).await {
                Ok(n) => n,
                Err(KernelError::Fs(FsError::NotFound))
                    if is_last && flags.contains(OpenFlags::O_CREAT) =>
                {
                    let n = cur
                        .create(&comp, FileType::File, mode, Some(crate::fs::date()))
                        .await?;
                    crate::process::inotify::notify_create(cur.id(), &comp, false).await;
                    n
                }
                Err(e) => return Err(e),
            };
            openat2_check_xdev(how_resolve, start_fs, next.id().fs_id())
                .map_err(map_open_how_err)?;
            if next.getattr().await?.file_type == FileType::Symlink {
                let magic = next.follow_link().await?;
                openat2_check_symlink(how_resolve, magic.is_some()).map_err(map_open_how_err)?;
                symlinks += 1;
                if symlinks > 40 {
                    return Err(FsError::Loop.into());
                }
                if let Some(target) = magic {
                    openat2_check_xdev(how_resolve, start_fs, target.id().fs_id())
                        .map_err(map_open_how_err)?;
                    cur = target;
                    continue;
                }
                let link = next.readlink().await?;
                if link.is_absolute() && (how_resolve & RESOLVE_BENEATH) != 0 {
                    return Err(FsError::CrossDevice.into());
                }
                if link.is_absolute() {
                    depth = 0;
                    cur = task.root.lock_save_irq().0.clone();
                }
                comps.extend(openat2_split_reversed(link.as_str()));
                continue;
            }
            cur = next;
        }
        let ft = cur.getattr().await?.file_type;
        if flags.contains(OpenFlags::O_DIRECTORY) && ft != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }
        let mut of = match ft {
            FileType::Directory => OpenFile::new(Box::new(DirFile::new(cur.clone())), flags),
            _ => OpenFile::new(Box::new(RegFile::new(cur.clone())), flags),
        };
        of.update(cur, path.to_owned());
        Arc::new(of)
    };
    Ok(task
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, fd_flags_for(flags))?
        .as_raw() as usize)
}
