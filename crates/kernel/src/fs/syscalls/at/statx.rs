use crate::{
    fs::{
        VFS,
        syscalls::at::{resolve_at_start_node, resolve_path_flags},
    },
    memory::uaccess::{copy_to_user_slice, cstr::UserCStr},
    process::fd_table::Fd,
    sched::syscall_ctx::ProcessCtx,
};
use alloc::borrow::ToOwned;
use core::ffi::c_char;
use elysia_lib::{
    error::Result,
    fs::path::Path,
    memory::address::{TUA, UA},
};

use super::AtFlags;
pub use stat::{StatX, StatXInput, StatXMask, build_statx};

pub async fn sys_statx(
    ctx: &ProcessCtx,
    dirfd: Fd,
    path: TUA<c_char>,
    flags: i32,
    mask: u32,
    statbuf: TUA<StatX>,
) -> Result<usize> {
    let mut buf = [0; 1024];
    let task = ctx.shared().clone();
    let flags = AtFlags::from_bits_truncate(flags);
    let mask = StatXMask::from_bits_truncate(mask);
    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);

    let start_node = resolve_at_start_node(ctx, dirfd, path, flags).await?;
    let node = resolve_path_flags(dirfd, path, start_node, &task, flags).await?;
    let attr = node.getattr().await?;

    let abs_fd =
        (flags.contains(AtFlags::AT_EMPTY_PATH) && path.as_str().is_empty() && !dirfd.is_atcwd())
            .then(|| {
                task.fd_table
                    .shared()
                    .lock_save_irq()
                    .get(dirfd)
                    .and_then(|f| f.path().filter(|p| p.is_absolute()).map(ToOwned::to_owned))
            })
            .flatten();
    let (mnt_id, is_mnt_root) = if let Some(abs) = abs_fd
        && let Ok((n, mid)) = VFS.resolve_with_mnt(&abs, &task, true).await
    {
        (mid, VFS.is_mount_root_in(n.id(), mid, Some(&task)))
    } else if path.is_absolute()
        && let Ok((n, mid)) = VFS
            .resolve_with_mnt(path, &task, !flags.contains(AtFlags::AT_SYMLINK_NOFOLLOW))
            .await
    {
        (mid, VFS.is_mount_root_in(n.id(), mid, Some(&task)))
    } else {
        VFS.mount_info_for_inode(attr.id, Some(&task))
    };

    let bytes = build_statx(StatXInput {
        mask,
        file_type_bits: u32::from(attr.file_type),
        perm_bits: attr.mode().bits().into(),
        nlink: attr.nlinks,
        uid: attr.uid.into(),
        gid: attr.gid.into(),
        ino: attr.id.inode_id(),
        fs_id: attr.id.fs_id(),
        size: attr.size,
        blocks: attr.blocks,
        atime: attr.atime,
        mtime: attr.mtime,
        ctime: attr.ctime,
        btime: attr.btime,
        mnt_id,
        is_mnt_root,
    })
    .to_le_bytes();
    copy_to_user_slice(&bytes, UA::from_value(statbuf.value())).await?;
    Ok(0)
}
