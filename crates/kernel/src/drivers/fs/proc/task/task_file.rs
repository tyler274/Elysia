//! `/proc/<pid>/*` kernel facade backed by [`proc_fmt`].

use crate::{
    drivers::fs::{
        cgroup::cgroup_path_for_thread_group,
        proc::{map_proc_err, static_attr},
    },
    process::{Tid, UserNsState, find_task_by_tid},
    sched::current_work,
    sync::SpinLock,
};
use alloc::{boxed::Box, format, string::String, string::ToString, sync::Arc, vec::Vec};
use async_trait::async_trait;
use clone::NsKind;
use core::{any::Any, sync::atomic::Ordering};
use elysia_lib::{
    error::{FsError, KernelError},
    fs::{DirStream, FileType, Inode, InodeId, attr::FileAttr, pathbuf::PathBuf},
    proc::caps::CapabilitiesFlags,
};
pub use proc_fmt::TaskFileType;
use proc_fmt::task_fmt::{
    CapMasks, TaskStatRow, UsernsCallerCreds, UsernsMapState, VmaSpan, apply_userns_write,
    copy_slice_at, format_proc_maps, format_proc_status_full, format_proc_task_stat,
    format_userns_file, summarize_vmas, task_file_requires_ptrace, task_file_truncatable,
};
use proc_fmt::{MapsVmaRow, parse_oom_score_adj};

pub(crate) fn mnt_ns_ino(task: &crate::process::Task) -> u64 {
    match task.mount_ns.lock_save_irq().as_ref() {
        None => proc_fmt::INIT_MNT_NS_INO,
        Some(ns) => proc_fmt::derived_mnt_ns_ino(Arc::as_ptr(ns) as usize as u64),
    }
}

pub(crate) fn ns_ino(task: &crate::process::Task, ft: TaskFileType) -> u64 {
    match ft {
        TaskFileType::NsMnt => mnt_ns_ino(task),
        TaskFileType::NsUser => {
            if !task.in_user_ns.load(Ordering::Acquire) {
                proc_fmt::INIT_USER_NS_INO
            } else {
                let ptr = Arc::as_ptr(&*task.user_ns.lock_save_irq()) as usize as u64;
                proc_fmt::derived_ns_ino(proc_fmt::INIT_USER_NS_INO, ptr)
            }
        }
        TaskFileType::NsUts => {
            if !task.uts_is_private.load(Ordering::Acquire) {
                proc_fmt::INIT_UTS_NS_INO
            } else {
                let ptr = Arc::as_ptr(&*task.uts_hostname.lock_save_irq()) as usize as u64;
                proc_fmt::derived_ns_ino(proc_fmt::INIT_UTS_NS_INO, ptr)
            }
        }
        TaskFileType::NsPid => match task.pid_ns.lock_save_irq().as_ref() {
            None => proc_fmt::INIT_PID_NS_INO,
            Some(ns) => {
                proc_fmt::derived_ns_ino(proc_fmt::INIT_PID_NS_INO, Arc::as_ptr(ns) as usize as u64)
            }
        },
        TaskFileType::NsIpc => match task.ipc_ns.lock_save_irq().as_ref() {
            None => proc_fmt::INIT_IPC_NS_INO,
            Some(ns) => {
                proc_fmt::derived_ns_ino(proc_fmt::INIT_IPC_NS_INO, Arc::as_ptr(ns) as usize as u64)
            }
        },
        TaskFileType::NsNet => match task.net_ns.lock_save_irq().as_ref() {
            None => proc_fmt::INIT_NET_NS_INO,
            Some(ns) => {
                proc_fmt::derived_ns_ino(proc_fmt::INIT_NET_NS_INO, Arc::as_ptr(ns) as usize as u64)
            }
        },
        _ => ft.init_ns_ino().unwrap_or(proc_fmt::INIT_MNT_NS_INO),
    }
}

pub(crate) enum CapturedNs {
    Mnt(Option<Arc<SpinLock<crate::fs::MountNamespace>>>),
    Uts {
        hostname: Arc<SpinLock<String>>,
        domainname: Arc<SpinLock<String>>,
        is_private: bool,
    },
    Ipc(Option<Arc<SpinLock<clone::ipc_ns::IpcNamespace>>>),
    User(Arc<SpinLock<UserNsState>>),
    Pid(Option<Arc<SpinLock<clone::pid_ns::PidNamespace>>>),
    Net(Option<Arc<crate::net::NetNsState>>),
}

pub(crate) struct ProcNsFileInode {
    id: InodeId,
    ns: CapturedNs,
    owner_in_user_ns: bool,
    owner_user_ns: Arc<SpinLock<UserNsState>>,
}

impl ProcNsFileInode {
    fn capture(id: InodeId, task: &crate::process::Task, ft: TaskFileType) -> Option<Self> {
        let owner_in_user_ns = task.in_user_ns.load(Ordering::Acquire);
        let owner_user_ns = task.user_ns.lock_save_irq().clone();
        let ns = match ft {
            TaskFileType::NsMnt => CapturedNs::Mnt(task.mount_ns.lock_save_irq().clone()),
            TaskFileType::NsUts => {
                let hostname = task.uts_hostname.lock_save_irq().clone();
                let domainname = task.uts_domainname.lock_save_irq().clone();
                let is_private = task.uts_is_private.load(Ordering::Acquire);
                CapturedNs::Uts {
                    hostname,
                    domainname,
                    is_private,
                }
            }
            TaskFileType::NsIpc => CapturedNs::Ipc(task.ipc_ns.lock_save_irq().clone()),
            TaskFileType::NsUser => CapturedNs::User(owner_user_ns.clone()),
            TaskFileType::NsPid => CapturedNs::Pid(task.pid_ns.lock_save_irq().clone()),
            TaskFileType::NsNet => CapturedNs::Net(task.net_ns.lock_save_irq().clone()),
            _ => return None,
        };
        Some(Self {
            id,
            ns,
            owner_in_user_ns,
            owner_user_ns,
        })
    }

    pub(crate) fn kind(&self) -> NsKind {
        match &self.ns {
            CapturedNs::Mnt(_) => NsKind::Mnt,
            CapturedNs::Uts { .. } => NsKind::Uts,
            CapturedNs::Ipc(_) => NsKind::Ipc,
            CapturedNs::User(_) => NsKind::User,
            CapturedNs::Pid(_) => NsKind::Pid,
            CapturedNs::Net(_) => NsKind::Net,
        }
    }

    pub(crate) fn owner_in_user_ns(&self) -> bool {
        self.owner_in_user_ns
    }

    pub(crate) fn owner_user_ns(&self) -> &Arc<SpinLock<UserNsState>> {
        &self.owner_user_ns
    }

    pub(crate) fn is_private(&self) -> bool {
        match &self.ns {
            CapturedNs::Mnt(ns) => ns.is_some(),
            CapturedNs::Uts { is_private, .. } => *is_private,
            CapturedNs::Ipc(ns) => ns.is_some(),
            CapturedNs::User(_) => self.owner_in_user_ns,
            CapturedNs::Pid(ns) => ns.is_some(),
            CapturedNs::Net(ns) => ns.is_some(),
        }
    }

    pub(crate) fn install(&self, task: &crate::process::Task) {
        match &self.ns {
            CapturedNs::Mnt(ns) => *task.mount_ns.lock_save_irq() = ns.clone(),
            CapturedNs::Uts {
                hostname,
                domainname,
                is_private,
            } => {
                *task.uts_hostname.lock_save_irq() = hostname.clone();
                *task.uts_domainname.lock_save_irq() = domainname.clone();
                task.uts_is_private.store(*is_private, Ordering::Release);
            }
            CapturedNs::Ipc(ns) => *task.ipc_ns.lock_save_irq() = ns.clone(),
            CapturedNs::User(ns) => {
                *task.user_ns.lock_save_irq() = ns.clone();
                task.in_user_ns
                    .store(self.owner_in_user_ns, Ordering::Release);
            }
            CapturedNs::Pid(ns) => *task.pid_ns_for_children.lock_save_irq() = ns.clone(),
            CapturedNs::Net(ns) => *task.net_ns.lock_save_irq() = ns.clone(),
        }
    }
}

#[async_trait]
impl Inode for ProcNsFileInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> elysia_lib::error::Result<usize> {
        Ok(0)
    }

    async fn getattr(&self) -> elysia_lib::error::Result<FileAttr> {
        let mut attr = static_attr(FileType::File, 0o444);
        attr.id = self.id;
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
}

pub struct ProcTaskFileInode {
    id: InodeId,
    file_type: TaskFileType,
    tid: Tid,
    process_stats: bool,
}

impl ProcTaskFileInode {
    pub fn new(tid: Tid, file_type: TaskFileType, process_stats: bool, id: InodeId) -> Self {
        Self {
            id,
            process_stats,
            tid,
            file_type,
        }
    }

    pub(crate) fn is_mountinfo(&self) -> bool {
        matches!(self.file_type, TaskFileType::Mountinfo)
    }

    async fn read_contents(&self) -> elysia_lib::error::Result<Vec<u8>> {
        let Some(task) = find_task_by_tid(self.tid) else {
            return Ok(b"State:\tGone\n".to_vec());
        };
        if task_file_requires_ptrace(self.file_type) {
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
                let creds = task.creds.lock_save_irq();
                let caps = creds.caps();
                format_proc_status_full(
                    name.as_str(),
                    &state.to_string(),
                    task.process.tgid.value(),
                    task.fd_table.lock_save_irq().len(),
                    task.tid.value(),
                    task.process.tasks.lock_save_irq().len(),
                    CapMasks {
                        inheritable: caps.inheritable().bits(),
                        permitted: caps.permitted().bits(),
                        effective: caps.effective().bits(),
                        bounding: caps.bounding().bits(),
                        ambient: caps.ambient().bits(),
                    },
                )
            }
            TaskFileType::Comm => format!("{}\n", name.as_str()),
            TaskFileType::Cmdline => {
                let exe = task.process.executable.lock_save_irq();
                let arg = exe.as_ref().map_or(name.as_str(), |e| e.as_str());
                return Ok(proc_fmt::sys_info::format_proc_cmdline(&[arg]));
            }
            TaskFileType::State => format!("{state}\n"),
            TaskFileType::Stat => {
                let proc_vm = task.vm.shared_vm();
                let vm = proc_vm.lock_save_irq();
                let summary = summarize_vmas(vm.mm().iter_vmas().map(|vma| VmaSpan {
                    start: vma.region().start_address().value(),
                    end: vma.region().end_address().value(),
                    size: vma.region().size(),
                    execute: vma.permissions().execute,
                    write: vma.permissions().write,
                    name: vma.name(),
                }));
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
                format_proc_task_stat(&TaskStatRow {
                    tgid: task.process.tgid.value(),
                    comm: name.as_str(),
                    state: &state.to_string(),
                    sid: task.process.sid.lock_save_irq().value(),
                    utime,
                    stime,
                    priority: *task.process.priority.lock_save_irq(),
                    num_threads: task.process.tasks.lock_save_irq().len(),
                    vm: summary,
                    last_cpu: task
                        .sched_data
                        .lock_save_irq()
                        .as_ref()
                        .map_or(0, |s| s.last_cpu),
                    start_brk: vm.start_brk().value(),
                })
            }
            TaskFileType::Cwd => task.cwd.lock_save_irq().1.as_str().to_string(),
            TaskFileType::Root => task.root.lock_save_irq().1.as_str().to_string(),
            TaskFileType::Maps => {
                let proc_vm = task.vm.shared_vm();
                let mut vm = proc_vm.lock_save_irq();
                let rows = vm.mm_mut().iter_vmas().map(|vma| MapsVmaRow {
                    start: vma.region().start_address().value(),
                    end: vma.region().end_address().value(),
                    read: vma.permissions().read,
                    write: vma.permissions().write,
                    execute: vma.permissions().execute,
                    shared: vma.is_shared(),
                    file_offset: vma.file_offset().unwrap_or_default(),
                    name: vma.name(),
                });
                format_proc_maps(rows)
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
            TaskFileType::Setgroups | TaskFileType::UidMap | TaskFileType::GidMap => {
                let ns = task.user_ns.lock_save_irq().clone();
                let st = ns.lock_save_irq();
                format_userns_file(
                    self.file_type,
                    UsernsMapState {
                        setgroups_deny: st.setgroups_deny,
                        uid_map: st.uid_map,
                        gid_map: st.gid_map,
                    },
                )
                .unwrap_or_default()
            }
            TaskFileType::OomScoreAdj => {
                format!("{}\n", task.oom_score_adj.load(Ordering::Relaxed))
            }
            TaskFileType::Mountinfo => {
                return Ok(crate::drivers::fs::proc::render_mountinfo(Some(&task)));
            }
            TaskFileType::NsMnt
            | TaskFileType::NsUser
            | TaskFileType::NsUts
            | TaskFileType::NsIpc
            | TaskFileType::NsPid
            | TaskFileType::NsNet
            | TaskFileType::NsCgroup => {
                let kind = self.file_type.ns_kind_name().unwrap_or("mnt");
                proc_fmt::format_ns_link(kind, ns_ino(&task, self.file_type))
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
        let ns = target.user_ns.lock_save_irq().clone();
        let mut st = ns.lock_save_irq();
        let mut map_state = UsernsMapState {
            setgroups_deny: st.setgroups_deny,
            uid_map: st.uid_map,
            gid_map: st.gid_map,
        };
        let caller_creds = caller.creds.lock_save_irq();
        let caps = caller_creds.caps();
        let written = apply_userns_write(
            self.file_type,
            &mut map_state,
            UsernsCallerCreds {
                euid: caller_creds.euid().into(),
                egid: caller_creds.egid().into(),
                has_cap_setuid: caps.is_capable(CapabilitiesFlags::CAP_SETUID),
                has_cap_setgid: caps.is_capable(CapabilitiesFlags::CAP_SETGID),
            },
            buf,
        )
        .map_err(map_proc_err)?;
        st.setgroups_deny = map_state.setgroups_deny;
        st.uid_map = map_state.uid_map;
        st.gid_map = map_state.gid_map;
        Ok(written)
    }
}

#[async_trait]
impl Inode for ProcTaskFileInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> elysia_lib::error::Result<usize> {
        let bytes = self.read_contents().await?;
        Ok(copy_slice_at(&bytes, offset, buf))
    }

    async fn write_at(&self, _offset: u64, buf: &[u8]) -> elysia_lib::error::Result<usize> {
        if matches!(self.file_type, TaskFileType::OomScoreAdj) {
            let target = find_task_by_tid(self.tid).ok_or(FsError::NotFound)?;
            let text = core::str::from_utf8(buf).map_err(|_| KernelError::InvalidValue)?;
            let parsed = parse_oom_score_adj(text).map_err(map_proc_err)?;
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
        task_file_truncatable(self.file_type)
            .then_some(())
            .ok_or(KernelError::NotPermitted)
    }

    async fn getattr(&self) -> elysia_lib::error::Result<FileAttr> {
        let ftype = if self.file_type.is_symlink() {
            FileType::Symlink
        } else {
            FileType::File
        };
        let mut attr = static_attr(ftype, self.file_type.mode_bits());
        attr.id = self.id;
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
            ft if ft.is_ns_link() => {
                let kind = ft.ns_kind_name().unwrap_or("mnt");
                Ok(proc_fmt::format_ns_link(kind, ns_ino(&task, ft)).into())
            }
            _ => Err(KernelError::NotSupported),
        }
    }

    async fn follow_link(&self) -> elysia_lib::error::Result<Option<Arc<dyn Inode>>> {
        if !self.file_type.is_ns_link() {
            return Ok(None);
        }
        if matches!(self.file_type, TaskFileType::NsCgroup) {
            return Ok(Some(
                crate::drivers::fs::proc::ProcTextFile::new(self.id, 0o444, Vec::new)
                    as Arc<dyn Inode>,
            ));
        }
        let task = find_task_by_tid(self.tid).ok_or(FsError::NotFound)?;
        let ns_inode = ProcNsFileInode::capture(self.id, &task, self.file_type)
            .ok_or(KernelError::InvalidValue)?;
        Ok(Some(Arc::new(ns_inode) as Arc<dyn Inode>))
    }
}
