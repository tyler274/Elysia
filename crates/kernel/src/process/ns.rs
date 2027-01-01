//! Linux `unshare(2)` namespace isolation (`CLONE_NEWUSER`, `CLONE_NEWUTS`,
//! `CLONE_NEWNS`, and sibling namespace flags).

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use elysia_lib::error::{KernelError, Result};

use crate::sched::syscall_ctx::ProcessCtx;
use crate::sync::SpinLock;
use clone::{CloneFlags, validate_unshare_flags};

pub async fn sys_unshare(ctx: &ProcessCtx, unshare_flags: u32) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let flags = validate_unshare_flags(unshare_flags).map_err(|_| KernelError::InvalidValue)?;
    let task = ctx.shared();
    let ns_mask = (flags.bits() as u64) & security::landlock::CLONE_NS_ALL;
    if ns_mask != 0 {
        crate::process::landlock::check_namespace(task, ns_mask)?;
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
