use crate::{ArchImpl, arch::Arch, sched::syscall_ctx::ProcessCtx};
use core::sync::atomic::AtomicBool;
use core::time::Duration;
use elysia_lib::{
    error::{KernelError, Result},
    proc::caps::CapabilitiesFlags,
};
use exit_state::{RebootAction, decode_reboot_cmd};

pub static CAD_ENABLED: AtomicBool = AtomicBool::new(false);

const REBOOT_SYNC_TIMEOUT: Duration = Duration::from_secs(5);

async fn sync_all_bounded(timeout: Duration) {
    let mut sleep_fut = core::pin::pin!(crate::drivers::timer::sleep(timeout));
    let mut sync_fut = core::pin::pin!(crate::fs::VFS.sync_all());
    let timed_out = core::future::poll_fn(|cx| {
        if sync_fut.as_mut().poll(cx).is_ready() {
            return core::task::Poll::Ready(false);
        }
        if sleep_fut.as_mut().poll(cx).is_ready() {
            return core::task::Poll::Ready(true);
        }
        core::task::Poll::Pending
    })
    .await;
    if timed_out {
        log::warn!(
            "VFS::sync_all timed out after {}s during reboot; proceeding",
            timeout.as_secs()
        );
    }
}

pub async fn sys_reboot(
    ctx: &ProcessCtx,
    magic: u32,
    magic2: u32,
    op: u32,
    _arg: usize,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    ctx.shared()
        .creds
        .lock_save_irq()
        .caps()
        .check_capable(CapabilitiesFlags::CAP_SYS_BOOT)?;

    let action = decode_reboot_cmd(magic, magic2, op).ok_or(KernelError::InvalidValue)?;
    match action {
        RebootAction::PowerOff | RebootAction::Halt => {
            sync_all_bounded(REBOOT_SYNC_TIMEOUT).await;
            ArchImpl::power_off()
        }
        RebootAction::Restart | RebootAction::Restart2 => {
            sync_all_bounded(REBOOT_SYNC_TIMEOUT).await;
            ArchImpl::restart()
        }
        RebootAction::CadOn => {
            CAD_ENABLED.store(true, core::sync::atomic::Ordering::SeqCst);
            Ok(0)
        }
        RebootAction::CadOff => {
            CAD_ENABLED.store(false, core::sync::atomic::Ordering::SeqCst);
            Ok(0)
        }
    }
}
