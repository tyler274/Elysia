//! Block device layer.

pub mod buffer;
pub mod cache;
#[cfg(feature = "ramdisk")]
pub mod ramdisk;
