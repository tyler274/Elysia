use super::at::stat::Stat;
use crate::memory::uaccess::copy_to_user;
use crate::{process::fd_table::Fd, sched::syscall_ctx::ProcessCtx};
use elysia_lib::{
    error::Result,
    fs::attr::{FileAttr, FilePermissions},
    memory::address::TUA,
};

pub async fn sys_fstat(ctx: &ProcessCtx, fd: Fd, statbuf: TUA<Stat>) -> Result<usize> {
    let fd = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get_checked(fd, security::capsicum::Rights::FSTAT)?;

    let attr = if let Some(inode) = fd.inode() {
        inode.getattr().await?
    } else {
        FileAttr {
            file_type: fd.file_type(),
            permissions: FilePermissions::from_bits_retain(0o600),
            ..FileAttr::default()
        }
    };

    copy_to_user(statbuf, attr.into()).await?;

    Ok(0)
}
