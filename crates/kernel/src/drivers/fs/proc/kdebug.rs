use alloc::{boxed::Box, format, string::String, vec::Vec};
use async_trait::async_trait;
use core::fmt::Write;
use elysia_lib::{
    error::KernelError,
    fs::{
        FileType, InodeId, SimpleFile,
        attr::{FileAttr, FilePermissions},
    },
    proc::caps::CapabilitiesFlags,
};
use security::ptrace::{KdebugAccess, evaluate_kdebug_access};

use crate::{kernel::kmsg, memory::heap, sched::current_work};

pub struct ProcKdebugInode {
    id: InodeId,
    attr: FileAttr,
}

impl ProcKdebugInode {
    pub fn new(id: InodeId) -> Self {
        Self {
            id,
            attr: FileAttr {
                file_type: FileType::File,
                permissions: FilePermissions::from_bits_retain(0o400),
                ..FileAttr::default()
            },
        }
    }
}

#[async_trait]
impl SimpleFile for ProcKdebugInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> elysia_lib::error::Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn read(&self) -> elysia_lib::error::Result<Vec<u8>> {
        let current = current_work();
        let caller_part = current.partition_handle.lock_save_irq().id.raw();
        let (has_cap_syslog, has_cap_sys_admin) = {
            let creds = current.creds.lock_save_irq();
            let caps = creds.caps();
            (
                caps.is_capable(CapabilitiesFlags::CAP_SYSLOG),
                caps.is_capable(CapabilitiesFlags::CAP_SYS_ADMIN),
            )
        };
        let access = evaluate_kdebug_access(caller_part, has_cap_syslog, has_cap_sys_admin);
        if access == KdebugAccess::Deny {
            return Err(KernelError::NotPermitted.into());
        }

        if access == KdebugAccess::SelfPartitionOnly {
            let mut full_parts = String::new();
            let _ = crate::process::partition::format_partition_health_report(&mut full_parts);
            let prefix = format!("part[{caller_part}] ");
            let mut scoped = String::new();
            for line in full_parts.lines() {
                if line.trim_start().starts_with(&prefix) {
                    let _ = writeln!(scoped, "{line}");
                }
            }
            return Ok(scoped.into_bytes());
        }

        let mut out = String::new();
        let _ = heap::format_health_report(&mut out);

        let (written, buffered, dropped) = kmsg::stats();
        let _ = writeln!(
            out,
            "kmsg: capacity={} written={} buffered={} dropped={}",
            kmsg::KMSG_CAPACITY,
            written,
            buffered,
            dropped
        );

        #[cfg(target_arch = "x86_64")]
        {
            let _ = crate::arch::x86_64::debug::format_debug_status(&mut out);
        }

        let _ = crate::process::partition::format_partition_health_report(&mut out);
        let _ = crate::kernel::memguard::format_status(&mut out);

        Ok(out.into_bytes())
    }
}
