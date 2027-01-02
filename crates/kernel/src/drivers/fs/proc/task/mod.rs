pub(crate) mod fd;
#[expect(clippy::module_inception)]
mod task;
pub(crate) mod task_file;

use crate::{
    drivers::fs::proc::{proc_id, static_attr},
    process::{Tid, find_task_by_tid},
};
use alloc::{boxed::Box, string::ToString, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::{any::Any, str::FromStr};
use elysia_lib::{
    error::{FsError, Result},
    fs::{DirStream, Dirent, FileType, Inode, InodeId, PROCFS_ID, SimpleDirStream, attr::FileAttr},
};
use task_file::{ProcTaskFileInode, TaskFileType, ns_ino};

pub struct ProcTaskInode {
    id: InodeId,
    tid: Tid,
    kind: u8,
}

impl ProcTaskInode {
    pub fn new(tid: Tid, is_task_dir: bool, inode_id: InodeId) -> Self {
        Self {
            id: inode_id,
            tid,
            kind: u8::from(is_task_dir),
        }
    }
}

#[async_trait]
impl Inode for ProcTaskInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let mut tid_buf = [0u8; 10];
        let tid_s = proc_fmt::format_u32_stack(self.tid.value(), &mut tid_buf);
        let id = proc_id(&[tid_s, name]);
        if self.kind == 2 {
            if name == ".." {
                return Ok(Arc::new(Self::new(self.tid, false, proc_id(&[tid_s]))));
            }
            let ft = proc_fmt::parse_ns_entry(name).ok_or(FsError::NotFound)?;
            let ino = find_task_by_tid(self.tid).map_or_else(
                || ft.init_ns_ino().unwrap_or(proc_fmt::INIT_MNT_NS_INO),
                |t| ns_ino(&t, ft),
            );
            let ns_id = InodeId::from_fsid_and_inodeid(PROCFS_ID, ino);
            return Ok(Arc::new(ProcTaskFileInode::new(self.tid, ft, false, ns_id)));
        }
        match name {
            "fdinfo" | "fd" => {
                return Ok(Arc::new(fd::ProcFdInode::new(
                    self.tid,
                    name == "fdinfo",
                    id,
                )));
            }
            "task" if self.kind == 0 => {
                return Ok(Arc::new(task::ProcTaskDirInode::new(self.tid, id)));
            }
            "ns" if self.kind == 0 => {
                return Ok(Arc::new(Self {
                    id,
                    tid: self.tid,
                    kind: 2,
                }));
            }
            _ => {}
        }
        let ft = TaskFileType::from_str(name).map_err(|()| FsError::NotFound)?;
        Ok(Arc::new(ProcTaskFileInode::new(
            self.tid,
            ft,
            self.kind == 1,
            id,
        )))
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(static_attr(FileType::Directory, 0o555))
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let tid_s = self.tid.value().to_string();
        let entries: Vec<Dirent> = proc_fmt::task_dir_entries(self.kind)
            .into_iter()
            .enumerate()
            .map(|(i, (name, k))| {
                let ft = match k {
                    1 => FileType::Directory,
                    2 => FileType::Symlink,
                    _ => FileType::File,
                };
                let id = if self.kind == 2 {
                    proc_id(&[&tid_s, "ns", name])
                } else {
                    proc_id(&[&tid_s, name])
                };
                Dirent::new(name.to_string(), id, ft, (i + 1) as u64)
            })
            .collect();
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
