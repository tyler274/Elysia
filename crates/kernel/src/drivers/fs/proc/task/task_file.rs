//! `/proc/<pid>/*` kernel facade backed by [`proc_fmt`].

use crate::{
    drivers::fs::cgroup::cgroup_path_for_thread_group,
    process::{Tid, find_task_by_tid},
    sched::current_work,
};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use async_trait::async_trait;
use core::{any::Any, sync::atomic::Ordering};
use elysia_lib::error::{FsError, KernelError};
use elysia_lib::fs::attr::{FileAttr, FilePermissions};
use elysia_lib::fs::pathbuf::PathBuf;
use elysia_lib::fs::{DirStream, FileType, Inode, InodeId};
use elysia_lib::proc::caps::CapabilitiesFlags;
pub use proc_fmt::TaskFileType;
use proc_fmt::{
    MapsVmaRow, ProcMapError, format_id_map, format_status, parse_id_map, parse_oom_score_adj,
    parse_setgroups, push_maps_line,
};

fn map_err(err: ProcMapError) -> KernelError {
    match err {
        ProcMapError::InvalidValue => KernelError::InvalidValue,
        ProcMapError::NotPermitted => KernelError::NotPermitted,
    }
}

pub struct ProcTaskFileInode {
    id: InodeId,
    file_type: TaskFileType,
    attr: FileAttr,
    tid: Tid,
    process_stats: bool,
}

impl ProcTaskFileInode {
    pub fn new(tid: Tid, file_type: TaskFileType, process_stats: bool, inode_id: InodeId) -> Self {
        let mode = file_type.mode_bits();
        let ftype = if file_type.is_symlink() {
            FileType::Symlink
        } else {
            FileType::File
        };
        Self {
            id: inode_id,
            attr: FileAttr {
                file_type: ftype,
                permissions: FilePermissions::from_bits_retain(mode),
                ..FileAttr::default()
            },
            process_stats,
            tid,
            file_type,
        }
    }

    async fn read_contents(&self) -> elysia_lib::error::Result<Vec<u8>> {
        let Some(task) = find_task_by_tid(self.tid) else {
            return Ok(b"State:\tGone\n".to_vec());
        };
        if matches!(
            self.file_type,
            TaskFileType::Maps | TaskFileType::Exe | TaskFileType::Cwd | TaskFileType::Root
        ) {
            crate::process::ptrace::check_ptrace_or_vm_access(
                &current_work(),
                &task,
                security::ptrace::PtraceMode::Read,
            )?;
        }
        let state = task.state.load(Ordering::Relaxed);
        let name = task.comm.lock_save_irq();
        let text = match self.file_type {
            TaskFileType::Status => {
                let mut s = format_status(
                    name.as_str(),
                    &state.to_string(),
                    task.process.tgid.value(),
                    task.fd_table.lock_save_irq().len(),
                    task.tid.value(),
                    task.process.tasks.lock_save_irq().len(),
                );
                let creds = task.creds.lock_save_irq();
                let caps = creds.caps();
                let mask = caps.effective().bits();
                let prm = caps.permitted().bits();
                let inh = caps.inheritable().bits();
                let bnd = caps.bounding().bits();
                let amb = caps.ambient().bits();
                use core::fmt::Write as _;
                let _ = writeln!(
                    s,
                    "CapInh:\t{inh:016x}\nCapPrm:\t{prm:016x}\nCapEff:\t{mask:016x}\nCapBnd:\t{bnd:016x}\nCapAmb:\t{amb:016x}"
                );
                s
            }
            TaskFileType::Comm => format!("{}\n", name.as_str()),
            TaskFileType::State => format!("{state}\n"),
            TaskFileType::Stat => {
                let proc_vm = task.vm.shared_vm();
                let vm = proc_vm.lock_save_irq();
                let (mut vsize, mut startcode, mut endcode, mut startstack) = (0, 0, 0, 0);
                let (mut start_data, mut end_data) = (0, 0);
                for vma in vm.mm().iter_vmas() {
                    let start = vma.region().start_address().value();
                    let end = vma.region().end_address().value();
                    vsize += vma.region().size();
                    if vma.name() == "[stack]" {
                        startstack = start;
                    } else if vma.permissions().execute {
                        if startcode == 0 || start < startcode {
                            startcode = start;
                        }
                        if end > endcode {
                            endcode = end;
                        }
                    } else if vma.permissions().write && !vma.name().starts_with('[') {
                        if start_data == 0 || start < start_data {
                            start_data = start;
                        }
                        if end > end_data {
                            end_data = end;
                        }
                    }
                }
                let (utime, stime) = if self.process_stats {
                    (
                        task.process.utime.load(Ordering::Relaxed),
                        task.process.stime.load(Ordering::Relaxed),
                    )
                } else {
                    (
                        task.utime.load(Ordering::Relaxed),
                        task.stime.load(Ordering::Relaxed),
                    )
                };
                format!(
                    "{} ({}) {}0 0 {} 0 0 0 0 0 0 0 {} {} 0 0 {} 0 {} 0 0 {} 0 0 {} {} {} 0 0 0 0 0 0 0 0 0 0 {} 0 0 0 0 0 {} {} {} 0 0 0 0 0 \n",
                    task.process.tgid.value(),
                    name.as_str(),
                    state,
                    task.process.sid.lock_save_irq().value(),
                    utime,
                    stime,
                    *task.process.priority.lock_save_irq(),
                    task.process.tasks.lock_save_irq().len(),
                    vsize,
                    startcode,
                    endcode,
                    startstack,
                    task.sched_data
                        .lock_save_irq()
                        .as_ref()
                        .map_or(0, |s| s.last_cpu),
                    start_data,
                    end_data,
                    vm.start_brk().value(),
                )
            }
            TaskFileType::Cwd => task.cwd.lock_save_irq().1.as_str().to_string(),
            TaskFileType::Root => task.root.lock_save_irq().1.as_str().to_string(),
            TaskFileType::Maps => {
                let mut output = String::new();
                let proc_vm = task.vm.shared_vm();
                let mut vm = proc_vm.lock_save_irq();
                for vma in vm.mm_mut().iter_vmas() {
                    push_maps_line(
                        &mut output,
                        &MapsVmaRow {
                            start: vma.region().start_address().value(),
                            end: vma.region().end_address().value(),
                            read: vma.permissions().read,
                            write: vma.permissions().write,
                            execute: vma.permissions().execute,
                            shared: vma.is_shared(),
                            file_offset: vma.file_offset().unwrap_or_default(),
                            name: vma.name(),
                        },
                    );
                }
                output
            }
            TaskFileType::Exe => task
                .process
                .executable
                .lock_save_irq()
                .as_ref()
                .map_or_else(|| "(deleted)".to_string(), |e| e.as_str().to_string()),
            TaskFileType::Cgroup => {
                format!("0::{}\n", cgroup_path_for_thread_group(task.process.tgid))
            }
            TaskFileType::Setgroups => {
                let ns = task.user_ns.lock_save_irq().clone();
                if ns.lock_save_irq().setgroups_deny {
                    "deny\n".to_string()
                } else {
                    "allow\n".to_string()
                }
            }
            TaskFileType::UidMap => {
                let ns = task.user_ns.lock_save_irq().clone();
                format_id_map(ns.lock_save_irq().uid_map)
            }
            TaskFileType::GidMap => {
                let ns = task.user_ns.lock_save_irq().clone();
                format_id_map(ns.lock_save_irq().gid_map)
            }
            TaskFileType::OomScoreAdj => {
                format!("{}\n", task.oom_score_adj.load(Ordering::Relaxed))
            }
            TaskFileType::Mountinfo => {
                return Ok(crate::drivers::fs::proc::render_mountinfo(Some(&task)));
            }
        };
        Ok(text.into_bytes())
    }

    fn write_userns_file(&self, buf: &[u8]) -> elysia_lib::error::Result<usize> {
        let target = find_task_by_tid(self.tid).ok_or(FsError::NotFound)?;
        let caller = current_work();
        if !target.in_user_ns.load(Ordering::Acquire) {
            return Err(KernelError::NotPermitted);
        }
        if caller.process.tgid != target.process.tgid {
            let caller_is_admin = caller
                .creds
                .lock_save_irq()
                .caps()
                .is_capable(CapabilitiesFlags::CAP_SYS_ADMIN);
            if !caller_is_admin {
                crate::process::ptrace::check_ptrace_or_vm_access(
                    &caller,
                    &target,
                    security::ptrace::PtraceMode::Attach,
                )?;
            }
        }
        let text = core::str::from_utf8(buf).map_err(|_| KernelError::InvalidValue)?;
        let ns = target.user_ns.lock_save_irq().clone();
        let mut st = ns.lock_save_irq();

        match self.file_type {
            TaskFileType::Setgroups => {
                let deny = parse_setgroups(text).map_err(map_err)?;
                if deny {
                    if st.gid_map.is_some() {
                        return Err(KernelError::NotPermitted);
                    }
                    st.setgroups_deny = true;
                } else if st.setgroups_deny {
                    return Err(KernelError::NotPermitted);
                }
                Ok(buf.len())
            }
            TaskFileType::UidMap | TaskFileType::GidMap => {
                let is_uid = matches!(self.file_type, TaskFileType::UidMap);
                let entry = parse_id_map(text).map_err(map_err)?;
                let caller_creds = caller.creds.lock_save_irq();
                if is_uid {
                    if st.uid_map.is_some() {
                        return Err(KernelError::NotPermitted);
                    }
                    let cap_ok = caller_creds
                        .caps()
                        .is_capable(CapabilitiesFlags::CAP_SETUID);
                    let euid: u32 = caller_creds.euid().into();
                    if !cap_ok && (entry.count != 1 || entry.outside != euid) {
                        return Err(KernelError::NotPermitted);
                    }
                    st.uid_map = Some((entry.inside, entry.outside, entry.count));
                } else {
                    if st.gid_map.is_some() {
                        return Err(KernelError::NotPermitted);
                    }
                    let cap_ok = caller_creds
                        .caps()
                        .is_capable(CapabilitiesFlags::CAP_SETGID);
                    let egid: u32 = caller_creds.egid().into();
                    if !cap_ok && (!st.setgroups_deny || entry.count != 1 || entry.outside != egid)
                    {
                        return Err(KernelError::NotPermitted);
                    }
                    st.gid_map = Some((entry.inside, entry.outside, entry.count));
                }
                Ok(buf.len())
            }
            _ => Err(KernelError::NotPermitted),
        }
    }
}

#[async_trait]
impl Inode for ProcTaskFileInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> elysia_lib::error::Result<usize> {
        let bytes = self.read_contents().await?;
        let end = usize::min(bytes.len().saturating_sub(offset as usize), buf.len());
        if end == 0 {
            return Ok(0);
        }
        buf[..end].copy_from_slice(&bytes[offset as usize..offset as usize + end]);
        Ok(end)
    }

    async fn write_at(&self, _offset: u64, buf: &[u8]) -> elysia_lib::error::Result<usize> {
        if matches!(self.file_type, TaskFileType::OomScoreAdj) {
            let target = find_task_by_tid(self.tid).ok_or(FsError::NotFound)?;
            let text = core::str::from_utf8(buf).map_err(|_| KernelError::InvalidValue)?;
            let parsed = parse_oom_score_adj(text).map_err(map_err)?;
            let caller = current_work();
            let current = target.oom_score_adj.load(Ordering::Relaxed);
            let same_tgid = caller.process.tgid == target.process.tgid;
            let has_cap = caller
                .creds
                .lock_save_irq()
                .caps()
                .is_capable(CapabilitiesFlags::CAP_SYS_RESOURCE);
            let new_val = net_sockopt::tcp_liveness::authorize_oom_score_adj_write(
                current, parsed, same_tgid, has_cap,
            )
            .map_err(|e| match e {
                net_sockopt::SockOptError::NotPermitted => KernelError::NotPermitted,
                _ => KernelError::InvalidValue,
            })?;
            target.oom_score_adj.store(new_val, Ordering::Relaxed);
            return Ok(buf.len());
        }
        self.write_userns_file(buf)
    }

    async fn truncate(&self, _len: u64) -> elysia_lib::error::Result<()> {
        match self.file_type {
            TaskFileType::Setgroups
            | TaskFileType::UidMap
            | TaskFileType::GidMap
            | TaskFileType::OomScoreAdj => Ok(()),
            _ => Err(KernelError::NotPermitted),
        }
    }

    async fn getattr(&self) -> elysia_lib::error::Result<FileAttr> {
        let mut attr = self.attr.clone();
        if let Some(task) = find_task_by_tid(self.tid) {
            let creds = task.creds.lock_save_irq();
            attr.uid = creds.uid();
            attr.gid = creds.gid();
        }
        Ok(attr)
    }

    async fn lookup(&self, _name: &str) -> elysia_lib::error::Result<Arc<dyn Inode>> {
        Err(FsError::NotADirectory.into())
    }

    async fn readdir(&self, _start_offset: u64) -> elysia_lib::error::Result<Box<dyn DirStream>> {
        Err(FsError::NotADirectory.into())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    async fn readlink(&self) -> elysia_lib::error::Result<PathBuf> {
        let task = find_task_by_tid(self.tid).ok_or(FsError::NotFound)?;
        match self.file_type {
            TaskFileType::Cwd => Ok(task.cwd.lock_save_irq().1.clone()),
            TaskFileType::Root => Ok(task.root.lock_save_irq().1.clone()),
            TaskFileType::Exe => task
                .process
                .executable
                .lock_save_irq()
                .as_ref()
                .map(|e| e.as_str().to_string().into())
                .ok_or_else(|| FsError::NotFound.into()),
            _ => Err(KernelError::NotSupported),
        }
    }
}
