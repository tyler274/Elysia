//! `/dev/full` character device: reads return zero bytes and writes always
//! fail with `ENOSPC` (`KernelError::NoSpace`).

#![forbid(unsafe_code)]

use crate::{
    drivers::{
        CharDriver, DriverManager, OpenableDevice, ReservedMajors, fs::dev::devfs,
        init::PlatformBus,
    },
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    kernel_driver,
    memory::uaccess::copy_to_user_slice,
};
use alloc::{boxed::Box, string::ToString, sync::Arc};
use async_trait::async_trait;
use core::{cmp::min, future::Future, pin::Pin};
use elysia_lib::{
    driver::CharDevDescriptor,
    error::{KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::address::UA,
};

const USER_COPY_CHUNK_SIZE: usize = 0x100;

static ZERO_BUF: [u8; USER_COPY_CHUNK_SIZE] = [0u8; USER_COPY_CHUNK_SIZE];

const fn full_write_result() -> Result<usize> {
    Err(KernelError::NoSpace)
}

struct FullFileOps;

#[async_trait]
impl FileOps for FullFileOps {
    async fn read(&mut self, _ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        self.readat(buf, count, 0).await
    }

    async fn readat(&mut self, mut buf: UA, mut count: usize, _offset: u64) -> Result<usize> {
        let requested = count;

        while count > 0 {
            let chunk_sz = min(count, USER_COPY_CHUNK_SIZE);
            copy_to_user_slice(&ZERO_BUF[..chunk_sz], buf).await?;

            buf = buf.add_bytes(chunk_sz);
            count -= chunk_sz;
        }

        Ok(requested)
    }

    async fn write(&mut self, _ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        self.writeat(buf, count, 0).await
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        full_write_result()
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(async { Ok(()) })
    }

    fn poll_write_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(async { Ok(()) })
    }
}

struct FullDev;

impl OpenableDevice for FullDev {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(Box::new(FullFileOps), flags)))
    }
}

struct FullCharDev {
    full_dev: Arc<dyn OpenableDevice>,
}

impl FullCharDev {
    fn new() -> Result<Self> {
        devfs().mknod(
            "full".to_string(),
            CharDevDescriptor {
                major: ReservedMajors::Full as _,
                minor: 0,
            },
            FilePermissions::from_bits_retain(0o666),
        )?;

        Ok(Self {
            full_dev: Arc::new(FullDev),
        })
    }
}

impl CharDriver for FullCharDev {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        if minor == 0 {
            Some(self.full_dev.clone())
        } else {
            None
        }
    }
}

/// Driver initialisation entry point invoked during kernel boot.
pub fn full_chardev_init(_bus: &mut PlatformBus, dm: &mut DriverManager) -> Result<()> {
    let cdev = FullCharDev::new()?;
    dm.register_char_driver(ReservedMajors::Full as _, Arc::new(cdev))
}

kernel_driver!(full_chardev_init);

#[cfg(test)]
mod tests {
    use super::*;
    use elysia_macros::ktest;

    #[ktest]
    fn full_reads_zeros_and_writes_nospace() {
        assert!(ZERO_BUF.iter().all(|&b| b == 0));
        assert!(matches!(full_write_result(), Err(KernelError::NoSpace)));
        let drv = FullCharDev {
            full_dev: Arc::new(FullDev),
        };
        assert!(drv.get_device(0).is_some());
        assert!(drv.get_device(1).is_none());
        assert!(drv.get_device(0).unwrap().open(OpenFlags::O_RDWR).is_ok());
    }
}
