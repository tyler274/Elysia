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
use prctl::statmount_openat2::*;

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
    if flags.contains(OpenFlags::O_TMPFILE) {
        return Err(KernelError::OpNotSupported);
    }
    let flags = if flags.contains(OpenFlags::O_PATH) {
        flags & !(OpenFlags::O_CREAT | OpenFlags::O_EXCL | OpenFlags::O_TRUNC)
    } else {
        flags
    };
    let umask = *task.process.umask.lock_save_irq() as u16;
    let mode = FilePermissions::from_bits_retain((how_mode as u16) & !umask);
    let file = if !openat2_requires_restricted_walk(how_resolve) {
        let start = resolve_at_start_node(ctx, dirfd, path, AtFlags::empty()).await?;
        VFS.open(path, flags, start, mode, &task).await?
    } else {
        let seed = if (how_resolve & RESOLVE_IN_ROOT) != 0 {
            Path::new(".")
        } else {
            path
        };
        let anchor = resolve_at_start_node(ctx, dirfd, seed, AtFlags::empty()).await?;
        let anchor_mnt = if (how_resolve & RESOLVE_IN_ROOT) != 0 && !dirfd.is_atcwd() {
            let p = task.fd_table.lock_save_irq().get(dirfd).and_then(|f| {
                f.path()
                    .filter(|p| p.is_absolute())
                    .map(alloc::borrow::ToOwned::to_owned)
            });
            if let Some(abs) = p
                && let Ok((_, mid)) = VFS.resolve_with_mnt(&abs, &task, true).await
            {
                mid
            } else {
                mount::ROOT_MOUNT_ID
            }
        } else if seed.is_absolute()
            && let Ok((_, mid)) = VFS.resolve_with_mnt(seed, &task, true).await
        {
            mid
        } else {
            mount::ROOT_MOUNT_ID
        };
        let nf = if cfg!(target_arch = "aarch64") {
            0o100_000
        } else {
            0o400_000
        };
        let o_nofollow = (how_flags & nf) != 0;
        let start_fs = anchor.id().fs_id();
        let mut cur = anchor.clone();
        let mut cur_mnt = anchor_mnt;
        let mut chain = alloc::vec![anchor.clone()];
        let (mut walk, mut created_new) = (Openat2Walk::new(path.as_str(), how_resolve), false);
        let mut magic_file = None;
        loop {
            let (comp, is_last) = match walk.next_step().map_err(map_open_how_err)? {
                WalkStep::Done => break,
                WalkStep::ResetToAnchor => {
                    cur = anchor.clone();
                    cur_mnt = anchor_mnt;
                    chain = alloc::vec![anchor.clone()];
                    continue;
                }
                WalkStep::Lookup { name, is_last } => (name, is_last),
            };
            cur = VFS.enter_mount(cur, &mut cur_mnt, &mut chain, Some(&task));
            let next = match cur.lookup(&comp).await {
                Ok(_) if is_last && flags.contains(OpenFlags::O_CREAT | OpenFlags::O_EXCL) => {
                    return Err(FsError::AlreadyExists.into());
                }
                Ok(n) => n,
                Err(KernelError::Fs(FsError::NotFound))
                    if is_last && flags.contains(OpenFlags::O_CREAT) =>
                {
                    if let Some(d) = crate::process::landlock::active(&task) {
                        let req = security::landlock::MAKE_REG
                            | security::landlock::open_access(flags.bits(), false);
                        crate::process::landlock::check(&d, &chain, req).await?;
                    }
                    let n = cur
                        .create(&comp, FileType::File, mode, Some(crate::fs::date()))
                        .await?;
                    crate::process::inotify::notify_create(cur.id(), &comp, false).await;
                    created_new = true;
                    n
                }
                Err(e) => return Err(e),
            };
            openat2_check_xdev(how_resolve, start_fs, next.id().fs_id())
                .map_err(map_open_how_err)?;
            if next.getattr().await?.file_type == FileType::Symlink {
                if is_last && o_nofollow {
                    return Err(FsError::Loop.into());
                }
                openat2_check_symlink(how_resolve, false).map_err(map_open_how_err)?;
                let pf = is_last
                    .then(|| {
                        next.as_any()
                            .downcast_ref::<crate::drivers::fs::proc::task::fd::ProcFdFile>()
                    })
                    .flatten();
                let magic = if let Some(p) = pf {
                    let f = p.target_file()?;
                    let inode = f.inode();
                    magic_file = Some(f);
                    if inode.is_none() {
                        if path.as_str().ends_with('/') {
                            return Err(FsError::NotADirectory.into());
                        }
                        cur = next;
                        chain.push(cur.clone());
                        break;
                    }
                    inode
                } else {
                    next.follow_link().await?
                };
                let link_str = if magic.is_some() {
                    String::new()
                } else {
                    String::from(next.readlink().await?.as_str())
                };
                let reset = walk
                    .expand_symlink(is_last, o_nofollow, magic.is_some(), &link_str)
                    .map_err(map_open_how_err)?;
                if let Some(target) = magic {
                    openat2_check_xdev(how_resolve, start_fs, target.id().fs_id())
                        .map_err(map_open_how_err)?;
                    cur = target.clone();
                    chain = alloc::vec![target];
                } else if reset {
                    let r = if (how_resolve & RESOLVE_IN_ROOT) != 0 {
                        cur_mnt = anchor_mnt;
                        anchor.clone()
                    } else {
                        cur_mnt = mount::ROOT_MOUNT_ID;
                        task.root.lock_save_irq().0.clone()
                    };
                    cur = r.clone();
                    chain = alloc::vec![r];
                }
                continue;
            }
            if comp == ".." {
                if chain.len() > 1 {
                    chain.pop();
                }
            } else {
                chain.push(next.clone());
            }
            cur = next;
        }
        cur = VFS.enter_mount(cur, &mut cur_mnt, &mut chain, Some(&task));
        let ft = cur.getattr().await?.file_type;
        let is_wr = flags.contains(OpenFlags::O_WRONLY) || flags.contains(OpenFlags::O_RDWR);
        let do_trunc = openat2_check_final(
            ft == FileType::Directory,
            ft == FileType::File,
            flags.contains(OpenFlags::O_DIRECTORY),
            is_wr,
            flags.contains(OpenFlags::O_TRUNC),
        )
        .map_err(|e| match e {
            OpenFinalCheck::NotADirectory => FsError::NotADirectory,
            OpenFinalCheck::IsADirectory => FsError::IsADirectory,
        })?;
        if !created_new && let Some(domain) = crate::process::landlock::active(&task) {
            let req = security::landlock::open_access(flags.bits(), ft == FileType::Directory);
            crate::process::landlock::check(&domain, &chain, req).await?;
        }
        if do_trunc {
            cur.truncate(0).await?;
            crate::process::inotify::notify_modify(cur.id()).await;
        }
        if let Some(src) = &magic_file
            && let Some(reopened) = VFS::reopen_magic_link(src, flags, path).await?
        {
            reopened
        } else {
            let mut f = match ft {
                FileType::Directory => OpenFile::new(Box::new(DirFile::new(cur.clone())), flags),
                _ => OpenFile::new(Box::new(RegFile::new(cur.clone())), flags),
            };
            f.update(cur, path.to_owned());
            Arc::new(f)
        }
    };
    Ok(task
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, fd_flags_for(flags))?
        .as_raw() as usize)
}
