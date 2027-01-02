use crate::drivers::fs::proc::{
    ProcSysStaticDir, ProcTextFile, dirent_for, elysia_trace::ProcElysiaWireInode,
    kdebug::read_kdebug, nvidia::ProcDriverDirInode, proc_id, static_attr, task::ProcTaskInode,
};
use crate::process::{TASK_LIST, TaskDescriptor, Tid, find_task_by_tid, thread_group::pid::PidT};
use crate::sched::{
    NUM_CONTEXT_SWITCHES, current_work, get_cpu_stat, sched_task::state::TaskState,
};
use crate::{
    arch::{Arch, ArchImpl},
    drivers::timer::uptime,
    kernel::{cpu_id::CpuId, kmsg, perf},
    memory::PAGE_ALLOC,
    process::clone::NUM_FORKS,
};
use alloc::{boxed::Box, string::ToString, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::sync::atomic::Ordering::Relaxed;
use elysia_lib::error::{self, FsError};
use elysia_lib::fs::{
    DirStream, FileType, Inode, InodeId, PROCFS_ID, SimpleDirStream, attr::FileAttr,
};
use elysia_lib::{memory::PAGE_SIZE, proc::caps::CapabilitiesFlags};
use proc_dir::{
    PROC_ROOT_MODE, PROC_STATIC_FIXED_ENTRIES, ProcRootEntry as E, parse_proc_root_entry,
};
use proc_fmt::{ProcSysDir, sys_info as si};
use security::mitigations::{KptrRestrict, scrub_kptr};

fn task_state_codes() -> Vec<u8> {
    use TaskState::{PendingSleep, PendingStop, Runnable, Running, Sleeping, Stopped, Woken};
    let state = |s| match s {
        Running | Runnable | Woken => b'R',
        Sleeping | Stopped | PendingSleep | PendingStop => b'S',
        _ => b'?',
    };
    TASK_LIST
        .lock_save_irq()
        .values()
        .filter_map(|t| t.upgrade().filter(|w| !w.state.is_finished()))
        .map(|t| state(t.state.load(Relaxed)))
        .collect()
}
fn read_stat() -> Vec<u8> {
    let row = |id| {
        let s = get_cpu_stat(CpuId::from_value(id));
        [
            s.user,
            s.nice,
            s.system,
            s.idle,
            s.iowait,
            s.irq,
            s.softirq,
            s.steal,
            s.guest,
            s.guest_nice,
        ]
    };
    let rows: Vec<_> = (0..ArchImpl::cpu_count()).map(row).collect();
    let (ctxt, forks) = (NUM_CONTEXT_SWITCHES.load(Relaxed), NUM_FORKS.load(Relaxed));
    si::format_proc_stat_from_states(&rows, ctxt, uptime().as_secs(), forks, &task_state_codes())
}
pub(super) fn has_cap_syslog() -> bool {
    current_work()
        .creds
        .lock_save_irq()
        .caps()
        .is_capable(CapabilitiesFlags::CAP_SYSLOG)
}
fn read_kallsyms() -> Vec<u8> {
    use crate::process::{prctl::sys_prctl, ptrace::sys_ptrace};
    let cap = has_cap_syslog();
    let syms = [
        ("kmain", 'T', crate::kmain as *const () as usize as u64),
        ("sys_prctl", 'T', sys_prctl as *const () as usize as u64),
        ("sys_ptrace", 'T', sys_ptrace as *const () as usize as u64),
    ];
    proc_fmt::task_fmt::format_kallsyms(&syms, |a| scrub_kptr(a, KptrRestrict::CapSyslogOnly, cap))
}
fn read_meminfo() -> Vec<u8> {
    let pa = PAGE_ALLOC.get().expect("PAGE_ALLOC must be initialised");
    proc_fmt::format_meminfo(pa.total_pages(), pa.free_pages(), PAGE_SIZE)
}
fn read_loadavg() -> Vec<u8> {
    si::format_loadavg_from_states(&task_state_codes(), current_work().process.tgid.value())
}
fn static_reader(entry: E) -> Option<fn() -> Vec<u8>> {
    Some(match entry {
        E::Stat => read_stat,
        E::Swaps => crate::memory::swap::format_proc_swaps,
        E::Meminfo => read_meminfo,
        E::Cmdline => || si::format_kernel_cmdline(&ArchImpl::get_cmdline().unwrap_or_default()),
        E::Cpuinfo => || si::format_default_cpuinfo(ArchImpl::cpu_count()),
        E::Uptime => || si::format_uptime(uptime().as_nanos(), 0),
        E::Loadavg => read_loadavg,
        E::Filesystems => || si::format_proc_filesystems(si::DEFAULT_PROC_FILESYSTEMS),
        E::Devices => proc_fmt::format_proc_devices,
        E::Kmsg => || kmsg::scrub_kmsg_bytes(&kmsg::snapshot(), has_cap_syslog()),
        E::Kallsyms => read_kallsyms,
        E::ElysiaTrace => perf::export_elysia_trace_bytes,
        E::ElysiaPerf => || perf::export_elysia_perf_text().into_bytes(),
        _ => return None,
    })
}

pub struct ProcRootInode {
    id: InodeId,
}

impl ProcRootInode {
    pub fn new() -> Self {
        Self {
            id: InodeId::from_fsid_and_inodeid(PROCFS_ID, 0),
        }
    }
}

#[async_trait]
impl Inode for ProcRootInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, name: &str) -> error::Result<Arc<dyn Inode>> {
        let entry = parse_proc_root_entry(name).ok_or(FsError::NotFound)?;
        let id = proc_id(&[name]);
        if let Some(reader) = static_reader(entry) {
            return Ok(ProcTextFile::new(id, 0o444, reader));
        }
        let current = current_work();
        let desc = match entry {
            E::Self_ => {
                TaskDescriptor::from_tgid_tid(current.pgid(), Tid::from_tgid(current.pgid()))
            }
            E::ThreadSelf => current.descriptor(),
            E::Mounts => return Ok(ProcTextFile::new_mounts(id)),
            E::Net => return Ok(Arc::new(ProcSysStaticDir::new(id, ProcSysDir::Net))),
            E::Sys => return Ok(Arc::new(ProcSysStaticDir::new(id, ProcSysDir::Root))),
            E::Kdebug => return Ok(ProcTextFile::new_fallible(id, 0o400, read_kdebug)),
            E::ElysiaWire => return Ok(Arc::new(ProcElysiaWireInode::new(id))),
            E::Driver => return Ok(Arc::new(ProcDriverDirInode::new(id))),
            E::Pid(pid) => find_task_by_tid(Tid::from_pid_t(pid as PidT))
                .ok_or(FsError::NotFound)?
                .descriptor(),
            _ => unreachable!("static text entries handled above"),
        };
        Ok(Arc::new(ProcTaskInode::new(desc.tid(), false, id)))
    }

    async fn getattr(&self) -> error::Result<FileAttr> {
        Ok(static_attr(FileType::Directory, PROC_ROOT_MODE))
    }

    async fn readdir(&self, start_offset: u64) -> error::Result<Box<dyn DirStream>> {
        let mut entries = Vec::new();
        let mut push = |n: &str, k: &str, d: bool| {
            let off = (entries.len() + 1) as u64;
            entries.push(dirent_for(n, proc_id(&[k]), d, off));
        };
        for (tid, _) in TASK_LIST
            .lock_save_irq()
            .iter()
            .filter(|(_, t)| t.upgrade().is_some_and(|w| !w.state.is_finished()))
        {
            let name = tid.value().to_string();
            push(&name, &name, true);
        }
        let desc = current_work().descriptor();
        push("self", &desc.tgid().value().to_string(), true);
        push("thread-self", &desc.tid().value().to_string(), true);
        for &(name, is_dir) in PROC_STATIC_FIXED_ENTRIES {
            push(name, name, is_dir);
        }
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
