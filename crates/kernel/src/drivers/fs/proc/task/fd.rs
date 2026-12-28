use crate::drivers::fs::proc::{get_inode_id, procfs};
use crate::fs::open_file::OpenFile;
use crate::process::fd_table::Fd;
use crate::process::ptrace::check_ptrace_or_vm_access;
use crate::process::{Tid, find_task_by_tid};
use crate::sched::current_work;
use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use async_trait::async_trait;
use elysia_lib::error::Result;
use elysia_lib::error::{FsError, KernelError};
use elysia_lib::fs::attr::FileAttr;
use elysia_lib::fs::pathbuf::PathBuf;
use elysia_lib::fs::{
    DirStream, Dirent, FileType, Filesystem, Inode, InodeId, SimpleDirStream, SimpleFile,
};

pub struct ProcFdInode {
    id: InodeId,
    attr: FileAttr,
    tid: Tid,
    fd_info: bool,
}

impl ProcFdInode {
    pub fn new(tid: Tid, fd_info: bool, inode_id: InodeId) -> Self {
        Self {
            id: inode_id,
            attr: FileAttr {
                file_type: FileType::Directory,
                // Define appropriate file attributes for fdinfo.
                ..FileAttr::default()
            },
            tid,
            fd_info,
        }
    }

    fn dir_name(&self) -> &str {
        if self.fd_info { "fdinfo" } else { "fd" }
    }
}

#[async_trait]
impl Inode for ProcFdInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let fd: i32 = name.parse().map_err(|_| FsError::NotFound)?;
        let task = find_task_by_tid(self.tid).ok_or(FsError::NotFound)?;
        let fd_table = task.fd_table.lock_save_irq();
        if fd_table.get(Fd(fd)).is_none() {
            return Err(FsError::NotFound.into());
        }
        let fs = procfs();
        let inode_id = InodeId::from_fsid_and_inodeid(
            fs.id(),
            get_inode_id(&[&self.tid.value().to_string(), self.dir_name(), name]),
        );
        Ok(Arc::new(ProcFdFile::new(
            self.tid,
            self.fd_info,
            fd,
            inode_id,
        )))
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let task = find_task_by_tid(self.tid).ok_or(FsError::NotFound)?;
        let fd_table = task.fd_table.lock_save_irq();
        let mut entries = Vec::new();
        for fd in fd_table.open_fds() {
            let fd_str = fd.to_string();
            let next_offset = (entries.len() + 1) as u64;
            entries.push(Dirent {
                id: InodeId::from_fsid_and_inodeid(
                    self.id.fs_id(),
                    get_inode_id(&[&self.tid.value().to_string(), self.dir_name(), &fd_str]),
                ),
                offset: next_offset,
                file_type: if self.fd_info {
                    FileType::File
                } else {
                    FileType::Symlink
                },
                name: fd_str,
            });
        }

        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

pub struct ProcFdFile {
    id: InodeId,
    attr: FileAttr,
    tid: Tid,
    fd_info: bool,
    fd: i32,
}

impl ProcFdFile {
    pub fn new(tid: Tid, fd_info: bool, fd: i32, inode_id: InodeId) -> Self {
        Self {
            id: inode_id,
            attr: FileAttr {
                file_type: if fd_info {
                    FileType::File
                } else {
                    FileType::Symlink
                },
                // Define appropriate file attributes for fdinfo file.
                ..FileAttr::default()
            },
            tid,
            fd_info,
            fd,
        }
    }
    pub(crate) fn target_file(&self) -> Result<Arc<OpenFile>> {
        let task = find_task_by_tid(self.tid).ok_or(FsError::NotFound)?;
        check_ptrace_or_vm_access(&current_work(), &task, security::ptrace::PtraceMode::Read)?;
        task.fd_table
            .lock_save_irq()
            .get(Fd(self.fd))
            .ok_or_else(|| FsError::NotFound.into())
    }
}

#[async_trait]
impl SimpleFile for ProcFdFile {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn read(&self) -> Result<Vec<u8>> {
        if !self.fd_info {
            return Err(KernelError::NotSupported);
        }
        let fd_entry = self.target_file()?;
        let (_, ctx) = &mut *fd_entry.lock().await;
        Ok(format!("pos: {}\nflags: {}", ctx.pos, ctx.flags.bits()).into_bytes())
    }

    async fn readlink(&self) -> Result<PathBuf> {
        if self.fd_info {
            return Err(KernelError::NotSupported);
        }
        let file = self.target_file()?;
        if let Some(path) = file.path() {
            Ok(path.to_owned())
        } else {
            let (ops, _) = &*file.lock().await;
            ops.anonymous_name()
                .map(PathBuf::from)
                .ok_or(KernelError::NotSupported)
        }
    }

    async fn follow_link(&self) -> Result<Option<Arc<dyn Inode>>> {
        if self.fd_info {
            return Ok(None);
        }
        Ok(self.target_file()?.inode())
    }
}
