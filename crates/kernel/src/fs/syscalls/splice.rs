#[cfg(target_arch = "x86_64")]
use crate::memory::uaccess::{copy_from_user, copy_to_user};
use crate::{kernel::kpipe::KPipe, process::fd_table::Fd, sched::syscall_ctx::ProcessCtx};
use alloc::sync::Arc;
#[cfg(target_arch = "x86_64")]
use copy_range::{
    CopyRangeError, SpliceProgress, chunk_size_for_pipe, reject_same_file, resolve_transfer_error,
    validate_signed_offset, validate_splice_endpoints, validate_splice_flags,
};
use elysia_lib::{
    error::{KernelError, Result},
    memory::address::TUA,
};

#[cfg(target_arch = "x86_64")]
fn map_copy_range_err(err: CopyRangeError) -> KernelError {
    match err {
        CopyRangeError::InvalidValue => KernelError::InvalidValue,
        CopyRangeError::SeekPipe => KernelError::SeekPipe,
    }
}

pub async fn sys_sendfile(
    ctx: &ProcessCtx,
    out_fd: Fd,
    in_fd: Fd,
    _offset: TUA<u64>,
    mut count: usize,
) -> Result<usize> {
    let (reader, writer) = {
        let task = ctx.shared();
        let _fds_arc = task.fd_table.shared();
        let Nonefds = _fds_arc.lock_save_irq();

        let reader = fds.get(in_fd).ok_or(KernelError::BadFd)?;
        let writer = fds.get(out_fd).ok_or(KernelError::BadFd)?;

        (reader, writer)
    };

    if Arc::ptr_eq(&reader, &writer) {
        return Err(KernelError::InvalidValue);
    }

    let kbuf = KPipe::new()?;

    let (reader_ops, reader_ctx) = &mut *reader.lock().await;
    let (writer_ops, writer_ctx) = &mut *writer.lock().await;

    let mut total_written = 0;

    while count > 0 {
        let read = reader_ops.splice_into(reader_ctx, &kbuf, count).await?;

        if read == 0 {
            return Ok(total_written);
        }

        let mut to_write = read;

        while to_write > 0 {
            let written = writer_ops.splice_from(writer_ctx, &kbuf, to_write).await?;
            to_write -= written;
            total_written += written;
        }

        count -= read;
    }

    Ok(total_written)
}

/// Linux `splice(2)` (`SYS_splice`, x86_64 nr=275): move data between two file
/// descriptors where at least one endpoint is a pipe.
#[cfg(target_arch = "x86_64")]
pub async fn sys_splice(
    ctx: &ProcessCtx,
    fd_in: Fd,
    off_in: TUA<i64>,
    fd_out: Fd,
    off_out: TUA<i64>,
    len: usize,
    flags: u32,
) -> Result<usize> {
    validate_splice_flags(flags).map_err(map_copy_range_err)?;

    let (reader, writer) = {
        let task = ctx.shared();
        let _fds_arc = task.fd_table.shared();
        let Nonefds = _fds_arc.lock_save_irq();
        let reader = fds.get(fd_in).ok_or(KernelError::BadFd)?;
        let writer = fds.get(fd_out).ok_or(KernelError::BadFd)?;
        (reader, writer)
    };

    reject_same_file(Arc::ptr_eq(&reader, &writer)).map_err(map_copy_range_err)?;

    let kbuf = KPipe::new()?;
    // Lock open file descriptions in address order to avoid AB-BA deadlocks
    // when two tasks splice between the same pair in opposite directions.
    let (mut reader_guard, mut writer_guard) = if Arc::as_ptr(&reader) < Arc::as_ptr(&writer) {
        (reader.lock().await, writer.lock().await)
    } else {
        let writer_g = writer.lock().await;
        let reader_g = reader.lock().await;
        (reader_g, writer_g)
    };
    let (reader_ops, reader_ctx) = &mut *reader_guard;
    let (writer_ops, writer_ctx) = &mut *writer_guard;

    let in_is_pipe = reader_ops.is_pipe();
    let out_is_pipe = writer_ops.is_pipe();
    validate_splice_endpoints(
        in_is_pipe,
        out_is_pipe,
        !off_in.is_null(),
        !off_out.is_null(),
    )
    .map_err(map_copy_range_err)?;

    if len == 0 {
        return Ok(0);
    }

    let init_in_off = if !off_in.is_null() {
        validate_signed_offset(copy_from_user(off_in).await?).map_err(map_copy_range_err)?
    } else {
        reader_ctx.pos
    };
    let init_out_off = if !off_out.is_null() {
        validate_signed_offset(copy_from_user(off_out).await?).map_err(map_copy_range_err)?
    } else {
        writer_ctx.pos
    };
    let mut progress = SpliceProgress::new(
        !off_in.is_null(),
        !off_out.is_null(),
        init_in_off,
        init_out_off,
    );

    let mut remaining = len;

    while remaining > 0 {
        let chunk_sz = chunk_size_for_pipe(kbuf.capacity().get(), remaining);
        let saved_in = reader_ctx.pos;
        if !off_in.is_null() {
            reader_ctx.pos = progress.in_off();
        }
        let read = match reader_ops.splice_into(reader_ctx, &kbuf, chunk_sz).await {
            Ok(v) => {
                if !off_in.is_null() {
                    reader_ctx.pos = saved_in;
                }
                v
            }
            Err(e) => {
                if !off_in.is_null() {
                    reader_ctx.pos = saved_in;
                }
                if progress.total_written() > 0 {
                    if !off_in.is_null() {
                        copy_to_user(off_in, progress.in_off() as i64).await?;
                    }
                    if !off_out.is_null() {
                        copy_to_user(off_out, progress.out_off() as i64).await?;
                    }
                }
                return resolve_transfer_error(progress.total_written(), e);
            }
        };

        if read == 0 {
            break;
        }

        let mut to_write = read;
        let mut short_write = false;
        while to_write > 0 {
            let saved_out = writer_ctx.pos;
            if !off_out.is_null() {
                writer_ctx.pos = progress.out_off();
            }
            let written = match writer_ops.splice_from(writer_ctx, &kbuf, to_write).await {
                Ok(v) => {
                    if !off_out.is_null() {
                        writer_ctx.pos = saved_out;
                    }
                    v
                }
                Err(e) => {
                    if !off_out.is_null() {
                        writer_ctx.pos = saved_out;
                    }
                    if progress.total_written() > 0 {
                        if !off_in.is_null() {
                            copy_to_user(off_in, progress.in_off() as i64).await?;
                        }
                        if !off_out.is_null() {
                            copy_to_user(off_out, progress.out_off() as i64).await?;
                        }
                    }
                    return resolve_transfer_error(progress.total_written(), e);
                }
            };
            if written == 0 {
                short_write = true;
                break;
            }
            to_write -= written;
            progress.record_write(written);
        }

        remaining -= read;
        if !off_in.is_null() {
            copy_to_user(off_in, progress.in_off() as i64).await?;
        }
        if !off_out.is_null() {
            copy_to_user(off_out, progress.out_off() as i64).await?;
        }
        // Return after one transferred chunk whenever a pipe is involved so
        // single-threaded callers (e.g. `cat` splicing file <-> self-pipe)
        // never deadlock waiting for more data or pipe space.
        if short_write || ((in_is_pipe || out_is_pipe) && progress.total_written() > 0) {
            break;
        }
    }

    Ok(progress.total_written())
}
