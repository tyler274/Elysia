use crate::arch::ArchImpl;
use alloc::boxed::Box;
use elysia_lib::fs::{blk::buffer::BlockBuffer, filesystems::fat32::Fat32Filesystem};

super::blk_fs_driver!(Fat32FsDriver, "fat32fs", |dev, id| async move {
    Fat32Filesystem::<ArchImpl>::new(BlockBuffer::<ArchImpl>::new(dev), id).await
});
