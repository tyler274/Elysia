use alloc::{boxed::Box, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::any::Any;
use elysia_lib::{
    error::FsError,
    fs::{
        DirStream, FileType, Inode, InodeId,
        attr::{FileAttr, FilePermissions},
    },
};

use crate::{kernel::perf, sync::SpinLock};

pub struct ProcElysiaWireInode {
    id: InodeId,
    attr: FileAttr,
    snapshot: SpinLock<Option<Vec<u8>>>,
}

impl ProcElysiaWireInode {
    pub fn new(id: InodeId) -> Self {
        Self {
            id,
            attr: FileAttr {
                file_type: FileType::File,
                permissions: FilePermissions::from_bits_retain(0o444),
                ..FileAttr::default()
            },
            snapshot: SpinLock::new(None),
        }
    }
}

#[async_trait]
impl Inode for ProcElysiaWireInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> elysia_lib::error::Result<usize> {
        let mut guard = self.snapshot.lock_save_irq();
        if offset == 0 || guard.is_none() {
            *guard = Some(perf::export_elysia_wire_bytes());
        }
        let bytes = guard.as_deref().unwrap_or(&[]);
        // Keep the cached snapshot intact across EOF so multi-syscall readers
        // never re-snapshot a longer frame stream past `offset`.
        Ok(proc_fmt::task_fmt::copy_slice_at(bytes, offset, buf))
    }

    async fn getattr(&self) -> elysia_lib::error::Result<FileAttr> {
        Ok(self.attr.clone())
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
