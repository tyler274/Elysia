//! VFS driver registration and fail-closed probe adapters for the Wave 38
//! pure-safe filesystem crates (`fs-xfs`, `fs-ntfs`, `fs-exfat`, `fs-ceph`,
//! and `fs-nfs`).

use alloc::{boxed::Box, sync::Arc, vec};
use async_trait::async_trait;
use elysia_lib::{
    error::{KernelError, Result},
    fs::{BlockDevice, Filesystem},
};
use log::warn;

use crate::{drivers::Driver, fs::FilesystemDriver};

const NTFS_VBR_MIN_BYTES: usize = 512;
const EXFAT_VBR_REGION_BYTES: usize = 12 * 512;

/// Probes and validates an XFS v5 superblock sector via [`fs_xfs`].
#[allow(dead_code)] // Retained for follow-up RW XFS v5 mount bridge (DAB-761).
pub fn probe_xfs_v5_superblock(sector: &[u8]) -> Result<fs_xfs::sb::Superblock> {
    fs_xfs::sb::Superblock::decode(sector).map_err(|_| KernelError::InvalidValue)
}

/// Probes and validates an NTFS boot sector via [`fs_ntfs`].
pub fn probe_ntfs_boot_sector(sector: &[u8]) -> Result<fs_ntfs::boot::NtfsBootSector> {
    fs_ntfs::boot::NtfsBootSector::parse(sector).map_err(|_| KernelError::InvalidValue)
}

/// Probes and validates an exFAT volume boot region via [`fs_exfat`].
pub fn probe_exfat_vbr(region: &[u8]) -> Result<fs_exfat::vbr::ExfatVbr> {
    fs_exfat::vbr::ExfatVbr::parse_region(region).map_err(|_| KernelError::InvalidValue)
}

/// Decodes and CRC32C-validates a Ceph `msgr2` wire frame via [`fs_ceph`].
#[allow(dead_code)] // Retained for follow-up CephFS network mount transport (DAB-761).
pub fn probe_ceph_msgr2_frame(wire: &[u8]) -> Result<usize> {
    fs_ceph::msgr2::decode_frame(wire)
        .map(|(_, consumed)| consumed)
        .map_err(|_| KernelError::InvalidValue)
}

/// Decodes an NFSv4 `COMPOUND` RPC argument payload via [`fs_nfs`].
#[allow(dead_code)] // Retained for follow-up NFSv4 network mount transport (DAB-761).
pub fn probe_nfs4_compound(wire: &[u8]) -> Result<u32> {
    let mut dec = fs_nfs::xdr::XdrDecoder::new(wire);
    fs_nfs::nfs4::decode_compound_args(&mut dec)
        .map(|(minor, _)| minor)
        .map_err(|_| KernelError::InvalidValue)
}

async fn probe_block_fs(
    name: &str,
    device: Option<Box<dyn BlockDevice>>,
    min_bytes: usize,
    probe: fn(&[u8]) -> Result<()>,
) -> Result<Arc<dyn Filesystem>> {
    let Some(dev) = device else {
        warn!("Could not mount {name} with no block device");
        return Err(KernelError::InvalidValue);
    };
    let blk_sz = dev.block_size();
    if blk_sz == 0 {
        return Err(KernelError::InvalidValue);
    }
    let mut buf = vec![0u8; blk_sz.max(min_bytes).next_multiple_of(blk_sz)];
    dev.read(0, &mut buf).await?;
    probe(&buf)?;
    Err(KernelError::NotSupported)
}

macro_rules! wave38_driver {
    ($ty:ident, $name:literal, blk($min:expr, $probe:expr)) => {
        pub struct $ty;
        impl $ty {
            pub fn new() -> Self {
                Self
            }
        }
        impl Default for $ty {
            fn default() -> Self {
                Self::new()
            }
        }
        impl Driver for $ty {
            fn name(&self) -> &'static str {
                $name
            }
            fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
                Some(self)
            }
        }
        #[async_trait]
        impl FilesystemDriver for $ty {
            async fn construct(
                &self,
                _id: u64,
                dev: Option<Box<dyn BlockDevice>>,
            ) -> Result<Arc<dyn Filesystem>> {
                probe_block_fs($name, dev, $min, $probe).await
            }
        }
    };
    ($ty:ident, $name:literal, net) => {
        pub struct $ty;
        impl $ty {
            pub fn new() -> Self {
                Self
            }
        }
        impl Default for $ty {
            fn default() -> Self {
                Self::new()
            }
        }
        impl Driver for $ty {
            fn name(&self) -> &'static str {
                $name
            }
            fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
                Some(self)
            }
        }
        #[async_trait]
        impl FilesystemDriver for $ty {
            async fn construct(
                &self,
                _id: u64,
                dev: Option<Box<dyn BlockDevice>>,
            ) -> Result<Arc<dyn Filesystem>> {
                if dev.is_some() {
                    warn!(
                        "{} is a network filesystem and does not accept a block device",
                        $name
                    );
                    return Err(KernelError::InvalidValue);
                }
                Err(KernelError::NotSupported)
            }
        }
    };
}

wave38_driver!(
    Ntfs3FsDriver,
    "ntfs3",
    blk(NTFS_VBR_MIN_BYTES, |b| probe_ntfs_boot_sector(b)
        .map(|_| ()))
);
wave38_driver!(
    ExfatFsDriver,
    "exfat",
    blk(EXFAT_VBR_REGION_BYTES, |b| probe_exfat_vbr(b).map(|_| ()))
);
wave38_driver!(CephFsDriver, "ceph", net);
wave38_driver!(Nfs4FsDriver, "nfs4", net);
