use crate::drivers::fs::proc::cmdline::read_cmdline;
use crate::drivers::fs::proc::elysia_trace::{
    ProcElysiaWireInode, read_elysia_perf, read_elysia_trace,
};
use crate::drivers::fs::proc::get_inode_id;
use crate::drivers::fs::proc::kallsyms::ProcKallsymsInode;
use crate::drivers::fs::proc::kdebug::ProcKdebugInode;
use crate::drivers::fs::proc::kmsg::ProcKmsgInode;
use crate::drivers::fs::proc::meminfo::read_meminfo;
use crate::drivers::fs::proc::nvidia::ProcDriverDirInode;
use crate::drivers::fs::proc::stat::read_stat;
use crate::drivers::fs::proc::task::ProcTaskInode;
use crate::drivers::fs::proc::{ProcSysStaticDir, ProcTextFile, render_mounts};
use crate::process::thread_group::pid::PidT;
use crate::process::{TASK_LIST, TaskDescriptor, Tid, find_task_by_tid};
use crate::sched::current_work;
use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use async_trait::async_trait;
use elysia_lib::error;
use elysia_lib::error::FsError;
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
        let desc = match parse_proc_root_entry(name).ok_or(FsError::NotFound)? {
            ProcRootEntry::Self_ => {
                // FIXME: The group leader may have exited.
                TaskDescriptor::from_tgid_tid(current.pgid(), Tid::from_tgid(current.pgid()))
            }
            ProcRootEntry::ThreadSelf => current.descriptor(),
            ProcRootEntry::Stat => return Ok(ProcTextFile::new(id("stat"), 0o444, read_stat)),
            ProcRootEntry::Meminfo => {
                return Ok(ProcTextFile::new(id("meminfo"), 0o444, read_meminfo));
            }
            ProcRootEntry::Cmdline => {
                return Ok(ProcTextFile::new(id("cmdline"), 0o444, read_cmdline));
            }
            ProcRootEntry::Mounts => {
                return Ok(ProcTextFile::new(id("mounts"), 0o444, || {
                    let cur = current_work();
                    render_mounts(Some(&cur))
                }));
            }
            ProcRootEntry::Sys => return Ok(Arc::new(ProcSysStaticDir::new(id("sys"), false))),
            ProcRootEntry::Kmsg => return Ok(Arc::new(ProcKmsgInode::new(id("kmsg")))),
            ProcRootEntry::Kdebug => return Ok(Arc::new(ProcKdebugInode::new(id("kdebug")))),
            ProcRootEntry::Kallsyms => return Ok(Arc::new(ProcKallsymsInode::new(id("kallsyms")))),
            ProcRootEntry::ElysiaTrace => {
                return Ok(ProcTextFile::new(
                    id("elysia_trace"),
                    0o444,
                    read_elysia_trace,
                ));
            }
            ProcRootEntry::ElysiaPerf => {
                return Ok(ProcTextFile::new(
                    id("elysia_perf"),
                    0o444,
                    read_elysia_perf,
                ));
            }
            ProcRootEntry::ElysiaWire => {
                return Ok(Arc::new(ProcElysiaWireInode::new(id("elysia_wire"))));
            }
            ProcRootEntry::Driver => return Ok(Arc::new(ProcDriverDirInode::new(id("driver")))),
            ProcRootEntry::Pid(pid) => find_task_by_tid(Tid::from_pid_t(pid as PidT))
                .ok_or(FsError::NotFound)?
                .descriptor(),
        };

        Ok(Arc::new(ProcTaskInode::new(
            desc.tid(),
            false,
            InodeId::from_fsid_and_inodeid(self.id.fs_id(), get_inode_id(&[name])),
        )))
    }

    async fn getattr(&self) -> error::Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn readdir(&self, start_offset: u64) -> error::Result<Box<dyn DirStream>> {
        let mut entries: Vec<Dirent> = Vec::new();
        // Gather task list under interrupt-safe lock.
        let task_list = TASK_LIST.lock_save_irq();
        for (tid, _) in task_list
            .iter()
            .filter(|(_, task)| task.upgrade().is_some())
        {
            let name = tid.value().to_string();
            let inode_id = InodeId::from_fsid_and_inodeid(
                PROCFS_ID,
                get_inode_id(&[&tid.value().to_string()]),
            );
            let next_offset = (entries.len() + 1) as u64;
            entries.push(Dirent::new(
                name,
                inode_id,
                FileType::Directory,
                next_offset,
            ));
        }

        let current = current_work();

        entries.push(Dirent::new(
            "self".to_string(),
            InodeId::from_fsid_and_inodeid(
                PROCFS_ID,
                get_inode_id(&[&current.descriptor().tgid().value().to_string()]),
            ),
            FileType::Directory,
            (entries.len() + 1) as u64,
        ));
        entries.push(Dirent::new(
            "thread-self".to_string(),
            InodeId::from_fsid_and_inodeid(
                PROCFS_ID,
                get_inode_id(&[&current.descriptor().tid().value().to_string()]),
            ),
            FileType::Directory,
            (entries.len() + 1) as u64,
        ));
        for &(name, is_dir) in PROC_STATIC_FIXED_ENTRIES {
            let ft = if is_dir {
                FileType::Directory
            } else {
                FileType::File
            };
            entries.push(Dirent::new(
                name.to_string(),
                InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&[name])),
                ft,
                (entries.len() + 1) as u64,
            ));
        }

        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
