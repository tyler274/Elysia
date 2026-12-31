use crate::arch::ArchImpl;
use alloc::boxed::Box;
use elysia_lib::fs::{blk::buffer::BlockBuffer, filesystems::ext4::Ext4Filesystem};

super::blk_fs_driver!(Ext4FsDriver, "ext4fs", |dev, id| async move {
    Ext4Filesystem::<ArchImpl>::new(BlockBuffer::<ArchImpl>::new(dev), id).await
});
