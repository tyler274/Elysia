use core::convert::Infallible;

use crate::sched::syscall_ctx::ProcessCtx;

pub fn sys_umask(ctx: &ProcessCtx, new_umask: u32) -> core::result::Result<usize, Infallible> {
    let old_umask = ctx.shared().fs.swap_umask(new_umask);

    Ok(old_umask as _)
}
