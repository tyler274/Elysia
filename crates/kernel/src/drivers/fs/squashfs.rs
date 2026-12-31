use crate::arch::ArchImpl;
use alloc::boxed::Box;
use elysia_lib::fs::{blk::buffer::BlockBuffer, filesystems::squashfs::SquashFs};

super::blk_fs_driver!(SquashFsDriver, "squashfs", |dev, id| async move {
    SquashFs::<ArchImpl>::new(BlockBuffer::<ArchImpl>::new(dev), id).await
});
