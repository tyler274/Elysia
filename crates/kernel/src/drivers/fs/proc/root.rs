use crate::drivers::fs::proc::{
    ProcSysStaticDir, ProcTextFile,
    cmdline::read_cmdline,
    elysia_trace::{ProcElysiaWireInode, read_elysia_perf, read_elysia_trace},
    get_inode_id,
    kallsyms::ProcKallsymsInode,
    kdebug::ProcKdebugInode,
    kmsg::ProcKmsgInode,
    meminfo::read_meminfo,
    nvidia::ProcDriverDirInode,
    render_mounts,
    stat::read_stat,
    task::ProcTaskInode,
};
use crate::process::{TASK_LIST, TaskDescriptor, Tid, find_task_by_tid, thread_group::pid::PidT};
use crate::sched::current_work;
use alloc::{boxed::Box, string::ToString, sync::Arc, vec::Vec};
use async_trait::async_trait;
use elysia_lib::error::{self, FsError};
use elysia_lib::fs::attr::{FileAttr, FilePermissions};
use elysia_lib::fs::{DirStream, Dirent, FileType, Inode, InodeId, PROCFS_ID, SimpleDirStream};
use proc_dir::{PROC_ROOT_MODE, PROC_STATIC_FIXED_ENTRIES, ProcRootEntry, parse_proc_root_entry};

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
            ProcRootEntry::Mounts => {
                return text("mounts", || render_mounts(Some(&current_work())));
            }
            ProcRootEntry::Sys => return Ok(Arc::new(ProcSysStaticDir::new(id("sys"), false))),
            ProcRootEntry::Kmsg => return Ok(Arc::new(ProcKmsgInode::new(id("kmsg")))),
            ProcRootEntry::Kdebug => return Ok(Arc::new(ProcKdebugInode::new(id("kdebug")))),
            ProcRootEntry::Kallsyms => return Ok(Arc::new(ProcKallsymsInode::new(id("kallsyms")))),
            ProcRootEntry::ElysiaTrace => return text("elysia_trace", read_elysia_trace),
            ProcRootEntry::ElysiaPerf => return text("elysia_perf", read_elysia_perf),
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
        push(
            "self".to_string(),
            &desc.tgid().value().to_string(),
            FileType::Directory,
        );
        push(
            "thread-self".to_string(),
            &desc.tid().value().to_string(),
            FileType::Directory,
        );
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
