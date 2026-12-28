use crate::drivers::fs::proc::{
    ProcSysStaticDir, ProcTextFile, elysia_trace::ProcElysiaWireInode, get_inode_id,
    kdebug::read_kdebug, nvidia::ProcDriverDirInode, task::ProcTaskInode,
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
use core::sync::atomic::Ordering;
use elysia_lib::error::{self, FsError};
use elysia_lib::fs::attr::{FileAttr, FilePermissions};
use elysia_lib::fs::{DirStream, Dirent, FileType, Inode, InodeId, PROCFS_ID, SimpleDirStream};
use elysia_lib::{memory::PAGE_SIZE, proc::caps::CapabilitiesFlags};
use proc_dir::{PROC_ROOT_MODE, PROC_STATIC_FIXED_ENTRIES, ProcRootEntry, parse_proc_root_entry};
use security::mitigations::{KptrRestrict, scrub_kptr};

fn read_cmdline() -> Vec<u8> {
    ArchImpl::get_cmdline().unwrap_or_default().into_bytes()
}
fn read_meminfo() -> Vec<u8> {
    let pa = PAGE_ALLOC.get().expect("PAGE_ALLOC must be initialised");
    proc_fmt::format_meminfo(pa.total_pages(), pa.free_pages(), PAGE_SIZE)
}
fn read_stat() -> Vec<u8> {
    let cpu_rows: Vec<[usize; 10]> = (0..ArchImpl::cpu_count())
        .map(|id| {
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
        })
        .collect();
    let codes = TASK_LIST
        .lock_save_irq()
        .values()
        .filter_map(|t| t.upgrade())
        .map(|t| match t.state.load(Ordering::Relaxed) {
            TaskState::Running | TaskState::Runnable | TaskState::Woken => b'R',
            TaskState::Sleeping
            | TaskState::Stopped
            | TaskState::PendingSleep
            | TaskState::PendingStop => b'S',
            _ => b'?',
        })
        .collect::<Vec<u8>>();
    let (running, blocked) = proc_fmt::task_fmt::count_proc_stat_states(codes);
    proc_fmt::format_proc_stat(
        &cpu_rows,
        NUM_CONTEXT_SWITCHES.load(Ordering::Relaxed),
        uptime().as_secs(),
        NUM_FORKS.load(Ordering::Relaxed),
        running,
        blocked,
    )
}
pub(super) fn has_cap_syslog() -> bool {
    current_work()
        .creds
        .lock_save_irq()
        .caps()
        .is_capable(CapabilitiesFlags::CAP_SYSLOG)
}
fn read_kmsg() -> Vec<u8> {
    kmsg::scrub_kmsg_bytes(&kmsg::snapshot(), has_cap_syslog())
}
fn read_kallsyms() -> Vec<u8> {
    let cap = has_cap_syslog();
    let syms = [
        ("kmain", 'T', crate::kmain as *const () as usize as u64),
        (
            "sys_prctl",
            'T',
            crate::process::prctl::sys_prctl as *const () as usize as u64,
        ),
        (
            "sys_ptrace",
            'T',
            crate::process::ptrace::sys_ptrace as *const () as usize as u64,
        ),
    ];
    proc_fmt::task_fmt::format_kallsyms(&syms, |a| scrub_kptr(a, KptrRestrict::CapSyslogOnly, cap))
}

pub struct ProcRootInode {
    id: InodeId,
    attr: FileAttr,
}

impl ProcRootInode {
    pub fn new() -> Self {
        Self {
            id: InodeId::from_fsid_and_inodeid(PROCFS_ID, 0),
            attr: FileAttr {
                file_type: FileType::Directory,
                permissions: FilePermissions::from_bits_retain(PROC_ROOT_MODE),
                ..FileAttr::default()
            },
        }
    }
}

#[async_trait]
impl Inode for ProcRootInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, name: &str) -> error::Result<Arc<dyn Inode>> {
        let current = current_work();
        let id = |seg: &str| InodeId::from_fsid_and_inodeid(self.id.fs_id(), get_inode_id(&[seg]));
        let text = |seg, r| Ok(ProcTextFile::new(id(seg), 0o444, r) as Arc<dyn Inode>);
        let desc = match parse_proc_root_entry(name).ok_or(FsError::NotFound)? {
            ProcRootEntry::Self_ => {
                TaskDescriptor::from_tgid_tid(current.pgid(), Tid::from_tgid(current.pgid()))
            }
            ProcRootEntry::ThreadSelf => current.descriptor(),
            ProcRootEntry::Stat => return text("stat", read_stat),
            ProcRootEntry::Meminfo => return text("meminfo", read_meminfo),
            ProcRootEntry::Cmdline => return text("cmdline", read_cmdline),
            ProcRootEntry::Devices => return text("devices", proc_fmt::format_proc_devices),
            ProcRootEntry::Mounts => {
                return Ok(ProcTextFile::new_mounts(id("mounts")));
            }
            ProcRootEntry::Sys => return Ok(Arc::new(ProcSysStaticDir::new(id("sys"), false))),
            ProcRootEntry::Kmsg => return text("kmsg", read_kmsg),
            ProcRootEntry::Kdebug => {
                return Ok(ProcTextFile::new_fallible(id("kdebug"), 0o400, read_kdebug));
            }
            ProcRootEntry::Kallsyms => return text("kallsyms", read_kallsyms),
            ProcRootEntry::ElysiaTrace => {
                return text("elysia_trace", perf::export_elysia_trace_bytes);
            }
            ProcRootEntry::ElysiaPerf => {
                return text("elysia_perf", || {
                    perf::export_elysia_perf_text().into_bytes()
                });
            }
            ProcRootEntry::ElysiaWire => {
                return Ok(Arc::new(ProcElysiaWireInode::new(id("elysia_wire"))));
            }
            ProcRootEntry::Driver => return Ok(Arc::new(ProcDriverDirInode::new(id("driver")))),
            ProcRootEntry::Pid(pid) => find_task_by_tid(Tid::from_pid_t(pid as PidT))
                .ok_or(FsError::NotFound)?
                .descriptor(),
        };
        Ok(Arc::new(ProcTaskInode::new(desc.tid(), false, id(name))))
    }

    async fn getattr(&self) -> error::Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn readdir(&self, start_offset: u64) -> error::Result<Box<dyn DirStream>> {
        let mut entries = Vec::new();
        let mut push = |name: alloc::string::String, key: &str, ft| {
            let iid = InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&[key]));
            let off = (entries.len() + 1) as u64;
            entries.push(Dirent::new(name, iid, ft, off));
        };
        for (tid, _) in TASK_LIST
            .lock_save_irq()
            .iter()
            .filter(|(_, t)| t.upgrade().is_some())
        {
            let name = tid.value().to_string();
            push(name.clone(), &name, FileType::Directory);
        }
        let desc = current_work().descriptor();
        for (name, key) in [
            ("self", desc.tgid().value().to_string()),
            ("thread-self", desc.tid().value().to_string()),
        ] {
            push(name.to_string(), &key, FileType::Directory);
        }
        for &(name, is_dir) in PROC_STATIC_FIXED_ENTRIES {
            let ft = if is_dir {
                FileType::Directory
            } else {
                FileType::File
            };
            push(name.to_string(), name, ft);
        }
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
