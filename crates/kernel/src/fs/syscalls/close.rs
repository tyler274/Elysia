use crate::{
    fs::syscalls::flock::release_posix_for_file,
    process::{epoll::prune_closed_files, fd_table::Fd},
    sched::syscall_ctx::ProcessCtx,
};
use alloc::sync::Arc;
use elysia_lib::error::{KernelError, Result};
use fd_table::parse_close_range;

async fn release_file(file: Arc<crate::fs::open_file::OpenFile>) -> Result<()> {
    if let Some(file) = Arc::into_inner(file) {
        let (ops, ctx) = &mut *file.lock().await;
        ops.release(ctx).await?;
    }
    Ok(())
}

async fn close(ctx: &ProcessCtx, fd: Fd) -> Result<()> {
    let task = ctx.shared();
    let file = task
        .fd_table
        .shared()
        .lock_save_irq()
        .remove(fd)
        .ok_or(KernelError::BadFd)?;
    release_posix_for_file(task, &file);
    prune_closed_files(task, &[(fd, file.clone())]);
    release_file(file).await
}

pub async fn sys_close(ctx: &ProcessCtx, fd: Fd) -> Result<usize> {
    close(ctx, fd).await?;
    Ok(0)
}

pub async fn sys_close_range(ctx: &ProcessCtx, first: Fd, last: Fd, flags: i32) -> Result<usize> {
    let plan = parse_close_range(first.as_raw() as u32, last.as_raw() as u32, flags)
        .map_err(|_| KernelError::InvalidValue)?;
    let task = ctx.shared();
    if plan.unshare {
        let _ = task.fd_table.unshare_with_limit(task.nofile_limit());
    }
    if plan.set_cloexec {
        task.fd_table
            .shared()
            .lock_save_irq()
            .set_cloexec_range_filtered(plan.first, plan.last, plan.except);
        return Ok(0);
    }
    if !plan.except && plan.first == plan.last {
        let fd = Fd::from(plan.first as u64);
        let maybe_file = {
            let tbl_arc = task.fd_table.shared();
            let mut tbl = tbl_arc.lock_save_irq();
            if plan.cloexec_only && !tbl.is_cloexec(fd) {
                return Ok(0);
            }
            tbl.remove(fd)
        };
        if let Some(file) = maybe_file {
            release_posix_for_file(task, &file);
            prune_closed_files(task, &[(fd, file.clone())]);
            let _ = release_file(file).await;
        }
        return Ok(0);
    }
    let removed = task.fd_table.shared().lock_save_irq().remove_range_pairs(
        plan.first,
        plan.last,
        plan.except,
        plan.cloexec_only,
    );
    if !removed.is_empty() {
        for (_, file) in &removed {
            release_posix_for_file(task, file);
        }
        prune_closed_files(task, &removed);
        for (_, file) in removed {
            let _ = release_file(file).await;
        }
    }
    Ok(0)
}
