use crate::{
    fs::syscalls::at::{resolve_at_start_node, resolve_path_flags},
    memory::uaccess::{copy_to_user_slice, cstr::UserCStr},
    process::fd_table::Fd,
    sched::syscall_ctx::ProcessCtx,
};
use core::ffi::c_char;
use elysia_lib::{
    error::Result,
    fs::{FileType, attr::FileAttr, path::Path},
    memory::address::{TUA, UA},
};
use stat_abi::{StatInput, encode_rdev, encode_stat};

use super::AtFlags;

pub struct Stat;

pub(crate) async fn write_stat(statbuf: TUA<Stat>, attr: FileAttr) -> Result<()> {
    let bytes = encode_stat(StatInput {
        fs_id: attr.id.fs_id(),
        ino: attr.id.inode_id(),
        perm_bits: attr.mode().bits(),
        file_type_bits: u32::from(attr.file_type),
        nlink: attr.nlinks,
        uid: attr.uid.into(),
        gid: attr.gid.into(),
        rdev: match attr.file_type {
            FileType::CharDevice(d) | FileType::BlockDevice(d) => encode_rdev(d.major, d.minor),
            _ => 0,
        },
        size: attr.size,
        block_size: attr.block_size.into(),
        atime: attr.atime,
        mtime: attr.mtime,
        ctime: attr.ctime,
    });
    copy_to_user_slice(&bytes, UA::from_value(statbuf.value())).await
}

pub async fn sys_newfstatat(
    ctx: &ProcessCtx,
    dirfd: Fd,
    path: TUA<c_char>,
    statbuf: TUA<Stat>,
    flags: i32,
) -> Result<usize> {
    let mut buf = [0; 1024];
    let task = ctx.shared().clone();
    let flags = AtFlags::from_bits_truncate(flags);
    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);

    let start_node = resolve_at_start_node(ctx, dirfd, path, flags).await?;
    let node = resolve_path_flags(dirfd, path, start_node, &task, flags).await?;
    write_stat(statbuf, node.getattr().await?).await?;
    Ok(0)
}
