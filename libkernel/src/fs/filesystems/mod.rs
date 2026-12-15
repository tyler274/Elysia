//! Concrete filesystem implementations.

pub mod ext4;
pub mod fat32;
pub mod squashfs;
#[cfg(feature = "alloc")]
pub mod tmpfs;
