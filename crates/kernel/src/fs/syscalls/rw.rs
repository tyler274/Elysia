use crate::{
    console::chardev::PtyHandle, fs::open_file::OpenFile,
    fs::syscalls::chmod::clear_suid_sgid_if_needed, memory::uaccess::validate_user_buf,
    process::fd_table::Fd, sched::syscall_ctx::ProcessCtx,
};
use elysia_lib::{error::Result, fs::OpenFlags, memory::address::UA};

fn rec_vfs(t0: core::time::Duration) {
    crate::kernel::perf::record_vfs_latency_ns(
        crate::drivers::timer::uptime()
            .saturating_sub(t0)
            .as_nanos() as u64,
    );
}

pub(crate) async fn pty_handle(file: &OpenFile) -> Option<(PtyHandle, OpenFlags)> {
    let (ops, fctx) = &mut *file.lock().await;
    ops.as_pty_handle().map(|h| (h, fctx.flags))
}

pub async fn sys_write(ctx: &ProcessCtx, fd: Fd, user_buf: UA, count: usize) -> Result<usize> {
    let task = ctx.shared().clone();
    let file = task
        .fd_table
        .shared()
        .lock_save_irq()
        .get_checked(fd, security::capsicum::Rights::WRITE)?;
    validate_user_buf(user_buf, count)?;
    let t0 = crate::drivers::timer::uptime();
    let written = match pty_handle(&file).await {
        Some((h, fl)) => h.write_u(fl, user_buf, count).await?,
        None => {
            let (ops, fctx) = &mut *file.lock().await;
            ops.write(fctx, user_buf, count).await?
        }
    };
    rec_vfs(t0);
    if written > 0
        && let Some(inode) = file.inode()
    {
        clear_suid_sgid_if_needed(&task, &inode).await;
    }
    Ok(written)
}

pub async fn sys_read(ctx: &ProcessCtx, fd: Fd, user_buf: UA, count: usize) -> Result<usize> {
    let file = ctx
        .shared()
        .fd_table
        .shared()
        .lock_save_irq()
        .get_checked(fd, security::capsicum::Rights::READ)?;
    validate_user_buf(user_buf, count)?;
    let t0 = crate::drivers::timer::uptime();
    let res = match pty_handle(&file).await {
        Some((h, fl)) => h.read_u(fl, user_buf, count).await,
        None => {
            let (ops, fctx) = &mut *file.lock().await;
            ops.read(fctx, user_buf, count).await
        }
    };
    rec_vfs(t0);
    res
}

pub async fn sys_pwrite64(
    ctx: &ProcessCtx,
    fd: Fd,
    user_buf: UA,
    count: usize,
    offset: u64,
) -> Result<usize> {
    let task = ctx.shared().clone();
    let file = task.fd_table.shared().lock_save_irq().get_checked(
        fd,
        security::capsicum::Rights::WRITE.union(security::capsicum::Rights::SEEK),
    )?;
    validate_user_buf(user_buf, count)?;

    let written = {
        let (ops, _fctx) = &mut *file.lock().await;
        ops.writeat(user_buf, count, offset).await?
    };
    if written > 0
        && let Some(inode) = file.inode()
    {
        clear_suid_sgid_if_needed(&task, &inode).await;
    }
    Ok(written)
}

pub async fn sys_pread64(
    ctx: &ProcessCtx,
    fd: Fd,
    user_buf: UA,
    count: usize,
    offset: u64,
) -> Result<usize> {
    let file = ctx.shared().fd_table.shared().lock_save_irq().get_checked(
        fd,
        security::capsicum::Rights::READ.union(security::capsicum::Rights::SEEK),
    )?;
    validate_user_buf(user_buf, count)?;

    let (ops, _ctx) = &mut *file.lock().await;

    ops.readat(user_buf, count, offset).await
}
