//! Linux `unshare(2)` and `setns(2)` namespace isolation (`CLONE_NEWUSER`,
//! `CLONE_NEWUTS`, `CLONE_NEWNS`, and sibling namespace flags).

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use elysia_lib::{
    error::{KernelError, Result},
    proc::caps::CapabilitiesFlags,
};

use crate::drivers::fs::proc::task::task_file::ProcNsFileInode;
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;
use crate::sync::SpinLock;
use clone::{
    CloneFlags, SetnsError, check_setns_privilege, validate_setns_flags, validate_setns_nsfd,
    validate_unshare_flags,
};

fn map_setns_err(err: SetnsError) -> KernelError {
    match err {
        SetnsError::InvalidValue => KernelError::InvalidValue,
        SetnsError::NotPermitted => KernelError::NotPermitted,
    }
}

pub async fn sys_unshare(ctx: &ProcessCtx, unshare_flags: u32) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let flags = validate_unshare_flags(unshare_flags).map_err(|_| KernelError::InvalidValue)?;
    let task = ctx.shared();
    let ns_mask = (flags.bits() as u64) & security::landlock::CLONE_NS_ALL;
    if ns_mask != 0 {
        crate::process::landlock::check_namespace(task, ns_mask)?;
    }

    if flags.contains(CloneFlags::CLONE_FILES) {
        let _ = task.fd_table.unshare_with_limit(task.nofile_limit());
    }

    if flags.contains(CloneFlags::CLONE_FS) {
        task.fs.unshare();
    }

    if flags.contains(CloneFlags::CLONE_NEWUSER) {
        // Allocate a fresh user namespace mapping table without elevating global root caps.
        task.in_user_ns.store(true, Ordering::Release);
        *task.user_ns.lock_save_irq() =
            Arc::new(SpinLock::new(crate::process::UserNsState::default()));
    }

    if flags.contains(CloneFlags::CLONE_NEWUTS) {
        let mut uts = task.uts_hostname.lock_save_irq();
        let current_name = uts.lock_save_irq().clone();
        *uts = Arc::new(SpinLock::new(current_name));
        drop(uts);
        let mut dom = task.uts_domainname.lock_save_irq();
        let current_domain = dom.lock_save_irq().clone();
        *dom = Arc::new(SpinLock::new(current_domain));
        drop(dom);
        task.uts_is_private.store(true, Ordering::Release);
    }

    if flags.contains(CloneFlags::CLONE_NEWNS) {
        let mut mnt_ns = task.mount_ns.lock_save_irq();
        let forked = match mnt_ns.as_ref() {
            Some(existing) => existing.lock_save_irq().clone(),
            None => crate::fs::VFS.snapshot_mounts(),
        };
        *mnt_ns = Some(Arc::new(SpinLock::new(forked)));
    }

    if flags.contains(CloneFlags::CLONE_NEWPID) {
        // Per Linux unshare(2), CLONE_NEWPID applies to subsequent children, not the caller.
        *task.pid_ns_for_children.lock_save_irq() =
            Some(Arc::new(SpinLock::new(clone::pid_ns::PidNamespace::new())));
    }

    if flags.contains(CloneFlags::CLONE_NEWIPC) {
        *task.ipc_ns.lock_save_irq() =
            Some(Arc::new(SpinLock::new(clone::ipc_ns::IpcNamespace::new())));
    }

    if flags.contains(CloneFlags::CLONE_NEWNET) {
        *task.net_ns.lock_save_irq() = Some(Arc::new(crate::net::NetNsState::new()));
    }

    Ok(0)
}

/// Linux `setns(2)` (`x86_64 nr=308`, `arm64 nr=268`).
pub async fn sys_setns(ctx: &ProcessCtx, fd: Fd, nstype: u32) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let task = ctx.shared();
    let file = task
        .fd_table
        .shared()
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;
    validate_setns_flags(nstype).map_err(map_setns_err)?;
    let inode = file.inode().ok_or(KernelError::InvalidValue)?;
    let ns_file = inode
        .as_any()
        .downcast_ref::<ProcNsFileInode>()
        .ok_or(KernelError::InvalidValue)?;
    let target = validate_setns_nsfd(nstype, ns_file.kind()).map_err(map_setns_err)?;
    crate::process::landlock::check_namespace(task, target.clone_flag().bits() as u64)?;
    let has_cap_sys_admin = task
        .creds
        .lock_save_irq()
        .caps()
        .is_capable(CapabilitiesFlags::CAP_SYS_ADMIN);
    let caller_in_user_ns = task.in_user_ns.load(Ordering::Acquire);
    let caller_user_ns = task.user_ns.lock_save_irq().clone();
    let target_in_user_ns = ns_file.owner_in_user_ns();
    let same_user_ns = (!caller_in_user_ns && !target_in_user_ns)
        || (caller_in_user_ns
            && target_in_user_ns
            && Arc::ptr_eq(&caller_user_ns, ns_file.owner_user_ns()));
    let is_single_threaded = task.process.tasks.lock_save_irq().len() == 1;
    check_setns_privilege(
        target,
        has_cap_sys_admin,
        caller_in_user_ns,
        target_in_user_ns,
        same_user_ns,
        ns_file.is_private(),
        is_single_threaded,
    )
    .map_err(map_setns_err)?;
    ns_file.install(task);
    Ok(0)
}
