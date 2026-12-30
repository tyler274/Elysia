use crate::{
    fs::{fops::FileOps, open_file::FileCtx},
    kernel::kpipe::KPipe,
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice},
    process::thread_group::{
        Pgid,
        signal::{InterruptResult, Interruptable},
    },
    sched::current_work,
    sync::SpinLock,
};
use alloc::{boxed::Box, sync::Arc};
use async_trait::async_trait;
use cooker::TtyInputCooker;
use core::{cmp::min, pin::Pin};
use elysia_lib::{
    error::{KernelError, Result},
    fs::SeekFrom,
    memory::address::UA,
};
use futures::{
    future::{Either, select},
    pin_mut,
};
use tty::{TERMIOS2_BYTES, Termios2, WinSize, apply_meta_ioctl, decode_tty_ioctl};

use super::Console;

mod cooker;

#[derive(Debug, Default)]
pub struct TtyMetadata {
    pub winsz: WinSize,
    pub termios: Termios2,
    pub fg_pg: Option<Pgid>,
}

/// A trait for an object that can receive input bytes from a console driver.
pub trait TtyInputHandler: Send + Sync {
    /// Pushes a single byte of input into the TTY layer. This is typically
    /// called from a driver's interrupt handler.
    fn push_byte(&self, byte: u8);
}

pub struct Tty {
    console: Arc<dyn Console>,
    meta: Arc<SpinLock<TtyMetadata>>,
    input_cooker: Arc<SpinLock<TtyInputCooker>>,
}

impl Tty {
    pub fn new(console: Arc<dyn Console>, register_input: bool) -> Result<Self> {
        let meta = Arc::new(SpinLock::new(TtyMetadata::default()));

        let this = Self {
            console: console.clone(),
            meta: meta.clone(),
            input_cooker: Arc::new(SpinLock::new(TtyInputCooker::new(console.clone(), meta)?)),
        };

        if register_input {
            let tty_as_handler: Arc<dyn TtyInputHandler> = this.input_cooker.clone();
            console.register_input_handler(Arc::downgrade(&tty_as_handler));
            super::set_console_input_handler(Arc::downgrade(&tty_as_handler));
        }

        Ok(this)
    }

    fn process_and_write_chunk(&mut self, chunk: &[u8]) {
        let termios_flags = self.meta.lock_save_irq().termios.c_oflag;
        let console = &self.console;
        tty::emit_output(
            chunk,
            termios_flags,
            |raw| console.write_buf(raw),
            |b| console.write_char(b.into()),
        );
    }
}

pub(super) async fn tty_ioctl_xfer(
    req: usize,
    argp: usize,
    apply: impl FnOnce(tty::TtyIoctlCmd, &mut [u8; TERMIOS2_BYTES]) -> bool + Send,
) -> Result<usize> {
    let spec = decode_tty_ioctl(req).ok_or(KernelError::NotATty)?;
    let mut buf = [0u8; TERMIOS2_BYTES];
    if spec.in_len > 0 {
        copy_from_user_slice(UA::from_value(argp), &mut buf[..spec.in_len]).await?;
    }
    if !apply(spec.cmd, &mut buf) {
        return Err(KernelError::NotATty);
    }
    if spec.out_len > 0 {
        copy_to_user_slice(&buf[..spec.out_len], UA::from_value(argp)).await?;
    }
    Ok(0)
}

#[async_trait]
impl FileOps for Tty {
    async fn read(&mut self, _ctx: &mut FileCtx, usr_buf: UA, count: usize) -> Result<usize> {
        self.readat(usr_buf, count, 0).await
    }

    async fn readat(&mut self, usr_buf: UA, count: usize, _offset: u64) -> Result<usize> {
        let (cooked_pipe, eof_fut) = {
            let cooker = self.input_cooker.lock_save_irq();
            (
                cooker.cooked_buf_pipe(),
                cooker
                    .eof_pending()
                    .wait_until(|s| core::mem::take(s).then_some(())),
            )
        };
        let copy_fut = cooked_pipe.copy_to_user(usr_buf, count);
        pin_mut!(copy_fut);
        match select(copy_fut, eof_fut).interruptable().await {
            InterruptResult::Interrupted => Err(KernelError::Interrupted),
            InterruptResult::Uninterrupted(Either::Left((result, _))) => result,
            InterruptResult::Uninterrupted(Either::Right(_)) => Ok(0),
        }
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let (read_ready_fut, eof_fut) = {
            let cooker = self.input_cooker.lock_save_irq();
            (
                cooker.cooked_buf_pipe().read_ready(),
                cooker.eof_pending().wait_until(|s| s.then_some(())),
            )
        };
        Box::pin(async move {
            select(read_ready_fut, eof_fut).interruptable().await;
            Ok(())
        })
    }

    async fn write(&mut self, _ctx: &mut FileCtx, ptr: UA, count: usize) -> Result<usize> {
        self.writeat(ptr, count, 0).await
    }

    async fn writeat(&mut self, mut ptr: UA, count: usize, _offset: u64) -> Result<usize> {
        const CHUNK_SZ: usize = 128;
        let (mut remaining, mut total_written) = (count, 0);
        let mut user_chunk_buf = [0_u8; CHUNK_SZ];
        while remaining > 0 {
            let chunk_size = min(remaining, CHUNK_SZ);
            let raw_slice = &mut user_chunk_buf[..chunk_size];
            copy_from_user_slice(ptr, raw_slice).await?;
            self.process_and_write_chunk(raw_slice);
            ptr = ptr.add_bytes(chunk_size);
            total_written += chunk_size;
            remaining -= chunk_size;
        }
        Ok(total_written)
    }

    fn poll_write_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        Box::pin(async { Ok(()) })
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        let pgid = current_work().process.pgid.lock_save_irq().value();
        tty_ioctl_xfer(request, argp, |cmd, buf| {
            let mut m = self.meta.lock_save_irq();
            let TtyMetadata {
                winsz,
                termios,
                fg_pg,
            } = &mut *m;
            let mut fg = fg_pg.map(Pgid::value);
            let ok = apply_meta_ioctl(cmd, buf, winsz, termios, &mut fg, pgid);
            *fg_pg = fg.map(Pgid);
            ok
        })
        .await
    }

    async fn flush(&self, _ctx: &FileCtx) -> Result<()> {
        Ok(())
    }

    async fn splice_from(
        &mut self,
        _ctx: &mut FileCtx,
        kbuf: &KPipe,
        mut count: usize,
    ) -> Result<usize> {
        let (mut buf, mut total_bytes_read) = ([0; 32], 0);
        while count != 0 {
            let bytes_read = kbuf.pop_slice(&mut buf).await;
            if bytes_read == 0 {
                return Ok(total_bytes_read);
            }
            self.process_and_write_chunk(&buf[..bytes_read]);
            total_bytes_read += bytes_read;
            count -= bytes_read;
        }
        Ok(total_bytes_read)
    }

    async fn seek(&mut self, _ctx: &mut FileCtx, _pos: SeekFrom) -> Result<u64> {
        Err(KernelError::SeekPipe)
    }
}
