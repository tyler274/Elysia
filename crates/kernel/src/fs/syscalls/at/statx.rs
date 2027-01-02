use crate::{
    fs::{
        VFS,
        syscalls::at::{resolve_at_start_node, resolve_path_flags_with_mnt},
    },
    memory::uaccess::{copy_to_user_slice, cstr::UserCStr},
    process::fd_table::Fd,
    sched::syscall_ctx::ProcessCtx,
};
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
    let (node, mnt_id) = resolve_path_flags_with_mnt(dirfd, path, start_node, &task, flags).await?;
    let attr = node.getattr().await?;
    let is_mnt_root = VFS.is_mount_root_in(attr.id, mnt_id, Some(&task));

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
