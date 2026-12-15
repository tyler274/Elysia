use crate::{process::fd_table::Fd, sched::syscall_ctx::ProcessCtx};
use alloc::sync::Arc;
use bitflags::bitflags;
use libkernel::error::{KernelError, Result};

async fn close(ctx: &ProcessCtx, fd: Fd) -> Result<()> {
    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .remove(fd)
        .ok_or(KernelError::BadFd)?;

    if let Some(file) = Arc::into_inner(file) {
        let (ops, ctx) = &mut *file.lock().await;
        ops.release(ctx).await?;
    }
    Ok(())
}

pub async fn sys_close(ctx: &ProcessCtx, fd: Fd) -> Result<usize> {
    close(ctx, fd).await?;
    Ok(0)
}

bitflags! {
    pub struct CloseRangeFlags: u32 {
        const CLOSE_RANGE_UNSHARE = 1 << 1;
        const CLOSE_RANGE_CLOEXEC = 1 << 2;
    }
}

pub async fn sys_close_range(ctx: &ProcessCtx, first: Fd, last: Fd, flags: i32) -> Result<usize> {
    let flags = CloseRangeFlags::from_bits(flags as u32).ok_or(KernelError::InvalidValue)?;
    let first = first.as_raw() as u32;
    let last = last.as_raw() as u32;

    if first > last {
        return Err(KernelError::InvalidValue);
    }

    if flags.contains(CloseRangeFlags::CLOSE_RANGE_CLOEXEC) {
        ctx.shared()
            .fd_table
            .lock_save_irq()
            .set_cloexec_range(first, last);
        return Ok(0);
    }

    let removed = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .remove_range(first, last);

    for file in removed {
        if let Some(file) = Arc::into_inner(file) {
            let (ops, file_ctx) = &mut *file.lock().await;
            let _ = ops.release(file_ctx).await;
        }
    }

    Ok(0)
}
