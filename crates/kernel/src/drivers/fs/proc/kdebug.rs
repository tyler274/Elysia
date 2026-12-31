use crate::{
    drivers::fs::proc::root::has_cap_syslog, kernel::kmsg, memory::heap, sched::current_work,
};
use alloc::{string::String, vec::Vec};
use elysia_lib::{
    error::{KernelError, Result},
    proc::caps::CapabilitiesFlags,
};
use security::ptrace::{KdebugAccess, evaluate_kdebug_access};

pub(super) fn read_kdebug() -> Result<Vec<u8>> {
    let current = current_work();
    let caller_part = current.partition_handle.lock_save_irq().id.raw();
    let has_cap_sys_admin = current
        .creds
        .lock_save_irq()
        .caps()
        .is_capable(CapabilitiesFlags::CAP_SYS_ADMIN);
    let access = evaluate_kdebug_access(caller_part, has_cap_syslog(), has_cap_sys_admin);
    if access == KdebugAccess::Deny {
        return Err(KernelError::NotPermitted);
    }
    if access == KdebugAccess::SelfPartitionOnly {
        let mut full_parts = String::new();
        let _ = crate::process::partition::format_partition_health_report(&mut full_parts);
        return Ok(proc_fmt::task_fmt::filter_kdebug_partition(
            &full_parts,
            caller_part,
        ));
    }
    let mut out = String::new();
    let _ = heap::format_health_report(&mut out);
    let (written, buffered, dropped) = kmsg::stats();
    proc_fmt::task_fmt::push_kmsg_stats_line(
        &mut out,
        kmsg::KMSG_CAPACITY,
        written,
        buffered,
        dropped,
    );
    #[cfg(target_arch = "x86_64")]
    {
        let _ = crate::arch::x86_64::debug::format_debug_status(&mut out);
        let _ = crate::drivers::vmm::vfio_mdev::format_status(&mut out);
    }
    let _ = crate::process::partition::format_partition_health_report(&mut out);
    let _ = crate::kernel::memguard::format_status(&mut out);
    let _ = crate::kernel::security_wire::format_security_wire_report(&mut out);
    let _ = crate::memory::swap::format_swap_bypass_status(&mut out);
    let _ = crate::kernel::resilience_wire::format_resilience_status(&mut out);
    Ok(out.into_bytes())
}
