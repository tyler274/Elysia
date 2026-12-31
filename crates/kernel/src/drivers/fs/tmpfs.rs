use crate::memory::{PageOffsetTranslator, page::PgAllocGetter};
use crate::{arch::ArchImpl, drivers::Driver, fs::FilesystemDriver};
use alloc::{boxed::Box, sync::Arc};
use async_trait::async_trait;
use elysia_lib::error::{KernelError, Result};
use elysia_lib::fs::{
    BlockDevice, Filesystem,
    filesystems::tmpfs::{TmpFs, parse_tmpfs_mount_options},
};

type KTmpFs = TmpFs<ArchImpl, PgAllocGetter, PageOffsetTranslator>;

pub struct TmpFsDriver(bool);

impl TmpFsDriver {
    pub fn new() -> Self {
        Self(false)
    }

    pub fn ramfs() -> Self {
        Self(true)
    }
}

impl Driver for TmpFsDriver {
    fn name(&self) -> &'static str {
        if self.0 { "ramfs" } else { "tmpfs" }
    }
    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for TmpFsDriver {
    async fn construct(
        &self,
        id: u64,
        dev: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        self.construct_with_options(id, dev, None).await
    }

    async fn construct_with_options(
        &self,
        id: u64,
        dev: Option<Box<dyn BlockDevice>>,
        options: Option<&str>,
    ) -> Result<Arc<dyn Filesystem>> {
        if dev.is_some() {
            log::warn!("Unexpected block device for tmpfs/ramfs");
            return Err(KernelError::InvalidValue);
        }
        Ok(if self.0 {
            KTmpFs::new_ramfs(id, mount::RAMFS_DEFAULT_MAX_BYTES, mount::RAMFS_MAX_INODES)
        } else {
            let opts = options.map(parse_tmpfs_mount_options).unwrap_or_default();
            KTmpFs::new_with_options(id, opts)
        })
    }
}
