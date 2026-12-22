use alloc::{boxed::Box, sync::Arc};
use async_trait::async_trait;
use elysia_lib::{
    error::{KernelError, Result},
    fs::{BlockDevice, Filesystem, blk::buffer::BlockBuffer, filesystems::squashfs::SquashFs},
};
use log::warn;

use crate::{drivers::Driver, fs::FilesystemDriver};

pub struct SquashFsDriver;

impl SquashFsDriver {
    pub fn new() -> Self {
        Self
    }
}

impl Driver for SquashFsDriver {
    fn name(&self) -> &'static str {
        "squashfs"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for SquashFsDriver {
    async fn construct(
        &self,
        fs_id: u64,
        device: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        match device {
            Some(dev) => Ok(SquashFs::new(BlockBuffer::new(dev), fs_id).await?),
            None => {
                warn!("Could not mount squashfs with no block device");
                Err(KernelError::InvalidValue)
            }
        }
    }
}
