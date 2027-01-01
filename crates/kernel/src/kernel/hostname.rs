use crate::memory::uaccess::copy_from_user_slice;
use crate::sched::syscall_ctx::ProcessCtx;
use crate::sync::OnceLock;
use crate::sync::SpinLock;
use alloc::string::{String, ToString};
use alloc::vec;
use core::ffi::c_char;
use elysia_lib::error::{KernelError, Result};
use elysia_lib::memory::address::TUA;
use elysia_lib::proc::caps::CapabilitiesFlags;

static HOSTNAME: OnceLock<SpinLock<String>> = OnceLock::new();
static DOMAINNAME: OnceLock<SpinLock<String>> = OnceLock::new();

pub fn hostname() -> &'static SpinLock<String> {
    HOSTNAME.get_or_init(|| SpinLock::new(String::from("elysia-machine")))
}

pub fn domainname() -> &'static SpinLock<String> {
    DOMAINNAME.get_or_init(|| SpinLock::new(String::from(uts::DEFAULT_DOMAINNAME)))
}

fn require_uts_write_allowed(task: &crate::process::Task) -> Result<()> {
    let ns_allowed = task.in_user_ns.load(core::sync::atomic::Ordering::Acquire)
        && task
            .uts_is_private
            .load(core::sync::atomic::Ordering::Acquire);
    if !ns_allowed {
        let creds = task.creds.lock_save_irq();
        creds
            .caps()
            .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)?;
    }
    Ok(())
}

async fn read_uts_name(name_ptr: TUA<c_char>, name_len: usize) -> Result<String> {
    if name_len > uts::UTS_NAME_MAX {
        return Err(KernelError::NameTooLong);
    }
    let mut buf = vec![0u8; name_len];
    copy_from_user_slice(name_ptr.to_untyped(), &mut buf).await?;
    let name = uts::validate_uts_name_bytes(&buf).map_err(|err| match err {
        uts::UtsNameError::TooLong => KernelError::NameTooLong,
        uts::UtsNameError::InvalidUtf8 => KernelError::InvalidValue,
    })?;
    Ok(name.to_string())
}

pub async fn sys_sethostname(
    ctx: &ProcessCtx,
    name_ptr: TUA<c_char>,
    name_len: usize,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    require_uts_write_allowed(ctx.shared())?;
    let name = read_uts_name(name_ptr, name_len).await?;
    *ctx.shared().uts_hostname.lock_save_irq().lock_save_irq() = name;
    Ok(0)
}

pub async fn sys_setdomainname(
    ctx: &ProcessCtx,
    name_ptr: TUA<c_char>,
    name_len: usize,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    require_uts_write_allowed(ctx.shared())?;
    let name = read_uts_name(name_ptr, name_len).await?;
    *ctx.shared().uts_domainname.lock_save_irq().lock_save_irq() = name;
    Ok(0)
}

// pub async fn sys_gethostname(name_ptr: TUA<c_char>, name_len: usize) -> Result<usize> {
//     let hostname = hostname().lock_save_irq();
//     let bytes = hostname.as_bytes();
//     let len = core::cmp::min(bytes.len(), name_len);
//     copy_to_user_slice(&bytes[..len], name_ptr.to_untyped()).await?;
//     // Null-terminate if there's space
//     if name_len > len {
//         copy_to_user(name_ptr.add_bytes(len), 0u8).await?;
//     }
//     Ok(0)
// }
