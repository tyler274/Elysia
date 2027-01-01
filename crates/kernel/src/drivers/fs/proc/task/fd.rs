use crate::{
    drivers::fs::proc::{proc_id, static_attr},
    fs::open_file::OpenFile,
    process::{Tid, fd_table::Fd, find_task_by_tid, ptrace::check_ptrace_or_vm_access},
    sched::current_work,
};
use alloc::{borrow::ToOwned, boxed::Box, format, string::ToString, sync::Arc, vec::Vec};
use async_trait::async_trait;
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::{
        DirStream, Dirent, FileType, Inode, InodeId, SimpleDirStream, SimpleFile, attr::FileAttr,
        pathbuf::PathBuf,
    },
};

fn fd_entry_type(fd_info: bool) -> FileType {
    [FileType::Symlink, FileType::File][usize::from(fd_info)]
}

pub struct ProcFdInode {
    id: InodeId,
    tid: Tid,
    fd_info: bool,
}

impl ProcFdInode {
    pub fn new(tid: Tid, fd_info: bool, id: InodeId) -> Self {
        Self { id, tid, fd_info }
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
        Ok(static_attr(FileType::Directory, 0))
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let fd: i32 = name.parse().map_err(|_| FsError::NotFound)?;
        let task = find_task_by_tid(self.tid).ok_or(FsError::NotFound)?;
        task.fd_table
            .shared()
            .lock_save_irq()
            .get(Fd(fd))
            .ok_or(FsError::NotFound)?;
        let id = proc_id(&[&self.tid.value().to_string(), self.dir_name(), name]);
        Ok(Arc::new(ProcFdFile::new(self.tid, self.fd_info, fd, id)))
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let task = find_task_by_tid(self.tid).ok_or(FsError::NotFound)?;
        let _fd_table_arc = task.fd_table.shared();
        let Nonefd_table = _fd_table_arc.lock_save_irq();
        let mut entries = Vec::new();
        for fd in fd_table.open_fds() {
            let fd_str = fd.to_string();
            let next_offset = (entries.len() + 1) as u64;
            let id = proc_id(&[&self.tid.value().to_string(), self.dir_name(), &fd_str]);
            entries.push(Dirent::new(
                fd_str,
                id,
                fd_entry_type(self.fd_info),
                next_offset,
            ));
        }

        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

pub struct ProcFdFile {
    id: InodeId,
    tid: Tid,
    fd_info: bool,
    fd: i32,
}

impl ProcFdFile {
    pub fn new(tid: Tid, fd_info: bool, fd: i32, id: InodeId) -> Self {
        Self {
            id,
            tid,
            fd_info,
            fd,
        }
    }
    pub(crate) fn target_file(&self) -> Result<Arc<OpenFile>> {
        let task = find_task_by_tid(self.tid).ok_or(FsError::NotFound)?;
        check_ptrace_or_vm_access(&current_work(), &task, security::ptrace::PtraceMode::Read)?;
        task.fd_table
            .shared()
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
        Ok(static_attr(fd_entry_type(self.fd_info), 0))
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
        if let Some(path) = file
            .path()
            .filter(|p| pipe::is_nonempty_proc_path(p.as_str()))
        {
            Ok(path.to_owned())
        } else {
            let (ops, _) = &*file.lock().await;
            if ops.is_pipe()
                && let Some(i) = file.inode()
            {
                return Ok(PathBuf::from(format!("pipe:[{}]", i.id().inode_id())));
            }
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
