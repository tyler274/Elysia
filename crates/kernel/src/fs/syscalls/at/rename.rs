use core::ffi::c_char;

use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::{FileType, attr::FilePermissions, path::Path},
    memory::address::TUA,
    proc::caps::CapabilitiesFlags,
};

use crate::{
    fs::{
        VFS,
        syscalls::at::{AtFlags, resolve_at_start_node, resolve_start_mnt},
    },
    memory::uaccess::cstr::UserCStr,
    process::fd_table::Fd,
    sched::syscall_ctx::ProcessCtx,
};

// from linux/fcntl.h
const AT_RENAME_NOREPLACE: u32 = 0x0001; // Do not overwrite existing target.
const AT_RENAME_EXCHANGE: u32 = 0x0002; // Atomically exchange the target and source.
const AT_RENAME_WHITEOUT: u32 = 0x0004; // Create a whiteout entry for the old path.

pub async fn sys_renameat(
    ctx: &ProcessCtx,
    old_dirfd: Fd,
    old_path: TUA<c_char>,
    new_dirfd: Fd,
    new_path: TUA<c_char>,
) -> Result<usize> {
    sys_renameat2(ctx, old_dirfd, old_path, new_dirfd, new_path, 0).await
}

pub async fn sys_renameat2(
    ctx: &ProcessCtx,
    old_dirfd: Fd,
    old_path: TUA<c_char>,
    new_dirfd: Fd,
    new_path: TUA<c_char>,
    flags: u32,
) -> Result<usize> {
    let no_replace = flags & AT_RENAME_NOREPLACE != 0;
    let exchange = flags & AT_RENAME_EXCHANGE != 0;
    let whiteout = flags & AT_RENAME_WHITEOUT != 0; // TODO: implement whiteout, at some point

    if whiteout {
        return Err(KernelError::InvalidValue);
    }

    if (no_replace || whiteout) && exchange {
        return Err(KernelError::InvalidValue);
    }

    let mut buf = [0; 1024];
    let mut buf2 = [0; 1024];

    let task = ctx.shared().clone();

    let old_path = Path::new(
        UserCStr::from_ptr(old_path)
            .copy_from_user(&mut buf)
            .await?,
    );
    let new_path = Path::new(
        UserCStr::from_ptr(new_path)
            .copy_from_user(&mut buf2)
            .await?,
    );
    let old_name = old_path.file_name().ok_or(FsError::InvalidInput)?;
    let new_name = new_path.file_name().ok_or(FsError::InvalidInput)?;

    let old_start_node = resolve_at_start_node(ctx, old_dirfd, old_path, AtFlags::empty()).await?;
    let new_start_node = resolve_at_start_node(ctx, new_dirfd, new_path, AtFlags::empty()).await?;
    let old_start_mnt = resolve_start_mnt(old_dirfd, old_path, &task).await;
    let new_start_mnt = resolve_start_mnt(new_dirfd, new_path, &task).await;

    let (old_target, old_target_mnt) = VFS
        .resolve_path_with_mnt_from(
            old_path,
            old_start_node.clone(),
            false,
            old_start_mnt,
            &task,
        )
        .await?;
    if VFS.is_mount_root_in(old_target.id(), old_target_mnt, Some(&task)) {
        return Err(FsError::Busy.into());
    }
    if let Ok((new_target, new_target_mnt)) = VFS
        .resolve_path_with_mnt_from(
            new_path,
            new_start_node.clone(),
            false,
            new_start_mnt,
            &task,
        )
        .await
        && VFS.is_mount_root_in(new_target.id(), new_target_mnt, Some(&task))
    {
        return Err(FsError::Busy.into());
    }

    let (old_parent_inode, _, old_parent_mnt) = VFS
        .resolve_parent_dir_from_mnt(old_path, old_start_node, old_start_mnt, &task)
        .await?;
    let (new_parent_inode, _, new_parent_mnt) = VFS
        .resolve_parent_dir_from_mnt(new_path, new_start_node, new_start_mnt, &task)
        .await?;

    VFS.check_mount_writable(old_parent_mnt, &task)?;
    VFS.check_mount_writable(new_parent_mnt, &task)?;

    {
        let old_parent_attr = old_parent_inode.getattr().await?;
        let old_attr = old_target.getattr().await?;
        let new_parent_attr = new_parent_inode.getattr().await?;
        let new_attr = match new_parent_inode.lookup(new_name).await {
            Ok(attr) => Some(attr.getattr().await?),
            Err(_) => None,
        };

        VFS.check_dir_write_dac(&old_parent_attr, &task)?;
        VFS.check_dir_write_dac(&new_parent_attr, &task)?;

        let creds = task.creds.lock_save_irq();
        let euid = creds.euid();
        let old_sticky_denied = old_parent_attr
            .permissions
            .contains(FilePermissions::S_ISVTX)
            && old_attr.uid != euid
            && old_parent_attr.uid != euid;
        let new_sticky_denied = new_attr.as_ref().is_some_and(|na| {
            new_parent_attr
                .permissions
                .contains(FilePermissions::S_ISVTX)
                && na.uid != euid
                && new_parent_attr.uid != euid
        });
        if old_sticky_denied || new_sticky_denied {
            creds.caps().check_capable(CapabilitiesFlags::CAP_FOWNER)?;
        }
    }

    if exchange {
        if crate::process::landlock::active(&task).is_some() {
            let old_is_dir = old_parent_inode
                .lookup(old_name)
                .await?
                .getattr()
                .await?
                .file_type
                == FileType::Directory;
            let new_is_dir = new_parent_inode
                .lookup(new_name)
                .await?
                .getattr()
                .await?
                .file_type
                == FileType::Directory;
            let same_parent = alloc::sync::Arc::ptr_eq(&old_parent_inode, &new_parent_inode);
            crate::process::landlock::check_refer(
                &task,
                security::landlock::ReferKind::Rename,
                old_is_dir,
                core::slice::from_ref(&old_parent_inode),
                core::slice::from_ref(&new_parent_inode),
                same_parent,
            )?;
            crate::process::landlock::check_refer(
                &task,
                security::landlock::ReferKind::Rename,
                new_is_dir,
                core::slice::from_ref(&new_parent_inode),
                core::slice::from_ref(&old_parent_inode),
                same_parent,
            )?;
        }
        VFS.exchange(old_parent_inode, old_name, new_parent_inode, new_name)
            .await?;
    } else {
        if crate::process::landlock::active(&task).is_some() {
            let old_is_dir = old_parent_inode
                .lookup(old_name)
                .await?
                .getattr()
                .await?
                .file_type
                == FileType::Directory;
            let same_parent = alloc::sync::Arc::ptr_eq(&old_parent_inode, &new_parent_inode);
            crate::process::landlock::check_refer(
                &task,
                security::landlock::ReferKind::Rename,
                old_is_dir,
                core::slice::from_ref(&old_parent_inode),
                core::slice::from_ref(&new_parent_inode),
                same_parent,
            )?;
        }
        VFS.rename(
            old_parent_inode,
            old_name,
            new_parent_inode,
            new_name,
            no_replace,
        )
        .await?;
    }

    Ok(0)
}
