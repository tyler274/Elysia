pub(crate) mod fd;
// TODO: allowlist this across the codebase
#[expect(clippy::module_inception)]
mod task;
pub(crate) mod task_file;

use crate::drivers::fs::proc::task::task_file::{ProcTaskFileInode, TaskFileType};
use crate::drivers::fs::proc::{get_inode_id, procfs};
use crate::process::Tid;
use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use async_trait::async_trait;
use core::any::Any;
use core::str::FromStr;
use elysia_lib::error::FsError;
use elysia_lib::fs::attr::{FileAttr, FilePermissions};
use elysia_lib::fs::{
    DirStream, Dirent, FileType, Filesystem, Inode, InodeId, PROCFS_ID, SimpleDirStream,
};

pub struct ProcTaskInode {
    id: InodeId,
    attr: FileAttr,
    tid: Tid,
    is_task_dir: bool,
}

impl ProcTaskInode {
    pub fn new(tid: Tid, is_task_dir: bool, inode_id: InodeId) -> Self {
        Self {
            id: inode_id,
            attr: FileAttr {
                file_type: FileType::Directory,
                permissions: FilePermissions::from_bits_retain(0o555),
                ..FileAttr::default()
            },
            tid,
            is_task_dir,
        }
    }
}

#[async_trait]
impl Inode for ProcTaskInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, name: &str) -> elysia_lib::error::Result<Arc<dyn Inode>> {
        let fs = procfs();
        let inode_id = InodeId::from_fsid_and_inodeid(
            fs.id(),
            get_inode_id(&[&self.tid.value().to_string(), name]),
        );
        let kind = match name {
            "fdinfo" => Some(true),
            "fd" => Some(false),
            _ => None,
        };
        if let Some(is_fdinfo) = kind {
            return Ok(Arc::new(fd::ProcFdInode::new(
                self.tid, is_fdinfo, inode_id,
            )));
        } else if name == "task" && !self.is_task_dir {
            return Ok(Arc::new(task::ProcTaskDirInode::new(self.tid, inode_id)));
        }
        let file_type = TaskFileType::from_str(name).map_err(|()| FsError::NotFound)?;
        Ok(Arc::new(ProcTaskFileInode::new(
            self.tid,
            file_type,
            self.is_task_dir,
            inode_id,
        )))
    }

    async fn getattr(&self) -> elysia_lib::error::Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn readdir(&self, start_offset: u64) -> elysia_lib::error::Result<Box<dyn DirStream>> {
        let mut entries: Vec<Dirent> = Vec::new();
        let initial_str = self.tid.value().to_string();
        for (idx, &(name, kind)) in proc_fmt::PROC_TASK_DIR_ENTRIES.iter().enumerate() {
            let ft = match kind {
                1 => FileType::Directory,
                2 => FileType::Symlink,
                _ => FileType::File,
            };
            entries.push(Dirent::new(
                name.to_string(),
                InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&[&initial_str, name])),
                ft,
                (idx + 1) as u64,
            ));
        }
        if !self.is_task_dir {
            entries.push(Dirent::new(
                "task".to_string(),
                InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&[&initial_str, "task"])),
                FileType::Directory,
                16,
            ));
        }

        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
