#[cfg(test)]
use crate::kernel::hostname::{domainname, hostname};
use crate::sched::syscall_ctx::ProcessCtx;
use crate::{
    arch::{Arch, ArchImpl},
    memory::uaccess::copy_to_user_slice,
};
use elysia_lib::{error::Result, memory::address::TUA};
pub use uts::NewUtsname;
use uts::{DEFAULT_RELEASE as RELEASE, DEFAULT_SYSNAME as SYSNAME, copy_uts_bytes_nul_terminated};

/// Build a 6-field Linux `NewUtsname` with the current system information.
#[cfg(test)]
fn build_utsname() -> NewUtsname {
    let nodename = hostname().lock_save_irq().clone();
    let dom = domainname().lock_save_irq().clone();
    build_utsname_for(&nodename, &dom)
}

fn build_utsname_for(nodename: &str, domainname: &str) -> NewUtsname {
    let mut uts = NewUtsname::default();
    copy_uts_bytes_nul_terminated(&mut uts.sysname, SYSNAME.to_bytes());
    copy_uts_bytes_nul_terminated(&mut uts.nodename, nodename.as_bytes());
    copy_uts_bytes_nul_terminated(&mut uts.release, RELEASE.to_bytes());
    copy_uts_bytes_nul_terminated(&mut uts.version, env!("ELYSIA_VERSION").as_bytes());
    copy_uts_bytes_nul_terminated(&mut uts.machine, ArchImpl::name().as_bytes());
    copy_uts_bytes_nul_terminated(&mut uts.domainname, domainname.as_bytes());
    uts
}

/// Implements Linux `uname(2)` writing the 6-field `struct new_utsname` (390 bytes).
pub async fn sys_uname(ctx: &ProcessCtx, uts_ptr: TUA<NewUtsname>) -> Result<usize> {
    let task = ctx.shared();
    let nodename = task.uts_hostname.lock_save_irq().lock_save_irq().clone();
    let dom = task.uts_domainname.lock_save_irq().lock_save_irq().clone();
    let uts = build_utsname_for(&nodename, &dom);
    copy_to_user_slice(&uts.to_bytes(), uts_ptr.to_untyped()).await?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use crate::kernel::uname::{NewUtsname, SYSNAME, build_utsname};
    use core::ffi::CStr;
    use elysia_macros::ktest;

    #[ktest]
    fn sysname_correct() {
        let uts = build_utsname();
        let sysname_cstr = CStr::from_bytes_until_nul(&uts.sysname).unwrap();
        assert_eq!(sysname_cstr, SYSNAME);
    }

    #[ktest]
    fn version_format_smp() {
        let uts = build_utsname();
        let version_cstr = CStr::from_bytes_until_nul(&uts.version).unwrap();
        let version = version_cstr.to_str().unwrap();

        assert!(uts::is_valid_uts_version(version, cfg!(feature = "smp")));
    }

    #[ktest]
    fn domainname_default_and_new_utsname_size() {
        assert_eq!(core::mem::size_of::<NewUtsname>(), 390);
        let uts = build_utsname();
        let dom = CStr::from_bytes_until_nul(&uts.domainname).unwrap();
        assert_eq!(dom.to_str().unwrap(), uts::DEFAULT_DOMAINNAME);
    }
}
