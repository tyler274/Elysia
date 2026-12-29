//! Device virtual filesystem (`devfs`) kernel facade.
//!
//! All directory, device-node, and stream logic lives in the pure-safe
//! `#![forbid(unsafe_code)]` crate `fs_dev`.

use alloc::{boxed::Box, sync::Arc};
use async_trait::async_trait;
use elysia_lib::{
    error::{KernelError, Result},
    fs::{BlockDevice, Filesystem},
};
use log::warn;

use crate::{arch::ArchImpl, drivers::Driver, fs::FilesystemDriver, sync::OnceLock};

pub type DevFs = fs_dev::DevFs<ArchImpl>;

pub struct DevFsDriver(bool);

impl DevFsDriver {
    #[must_use]
    pub fn new() -> Self {
        Self(false)
    }
    #[must_use]
    pub fn devpts() -> Self {
        Self(true)
    }
}

impl Default for DevFsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver for DevFsDriver {
    fn name(&self) -> &'static str {
        if self.0 { "devpts" } else { "devfs" }
    }
    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for DevFsDriver {
    async fn construct(
        &self,
        _id: u64,
        dev: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        if dev.is_some() {
            warn!("devfs should have no backing store");
            return Err(KernelError::InvalidValue);
        }
        Ok(if self.0 { devpts() } else { devfs() })
    }
}

/// The single, global instance of the device filesystem.
static DEVFS_INSTANCE: OnceLock<Arc<DevFs>> = OnceLock::new();
static DEVPTS_INSTANCE: OnceLock<Arc<fs_dev::DevPtsFs<ArchImpl>>> = OnceLock::new();

/// Initializes and/or returns the global singleton `DevFs` instance.
pub fn devfs() -> Arc<DevFs> {
    DEVFS_INSTANCE
        .get_or_init(|| {
            log::info!("devfs initialized");
            DevFs::new()
        })
        .clone()
}

/// Initializes and/or returns the global singleton `DevPtsFs` instance.
pub fn devpts() -> Arc<fs_dev::DevPtsFs<ArchImpl>> {
    DEVPTS_INSTANCE
        .get_or_init(fs_dev::DevPtsFs::<ArchImpl>::new)
        .clone()
}
