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

/// Minimum sector bytes read when probing NTFS boot sectors.
const NTFS_VBR_MIN_BYTES: usize = 512;

/// Minimum bytes read when probing an exFAT volume boot region (12 sectors).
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

/// VFS driver registering `"ntfs3"` backed by [`fs_ntfs`].
pub struct Ntfs3FsDriver;

impl Ntfs3FsDriver {
    /// Creates a new NTFS (`ntfs3`) filesystem driver.
    pub fn new() -> Self {
        Self
    }
}

impl Default for Ntfs3FsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver for Ntfs3FsDriver {
    fn name(&self) -> &'static str {
        "ntfs3"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for Ntfs3FsDriver {
    async fn construct(
        &self,
        _fs_id: u64,
        device: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        let Some(dev) = device else {
            warn!("Could not mount ntfs3 with no block device");
            return Err(KernelError::InvalidValue);
        };
        let blk_sz = dev.block_size();
        if blk_sz == 0 {
            return Err(KernelError::InvalidValue);
        }
        let read_len = core::cmp::max(blk_sz, NTFS_VBR_MIN_BYTES).next_multiple_of(blk_sz);
        let mut buf = vec![0u8; read_len];
        dev.read(0, &mut buf).await?;
        let _boot = probe_ntfs_boot_sector(&buf)?;
        // Full live BlockDevice-backed NtfsVolume mount bridge is tracked as a follow-up.
        Err(KernelError::NotSupported)
    }
}

/// VFS driver registering `"exfat"` backed by [`fs_exfat`].
pub struct ExfatFsDriver;

impl ExfatFsDriver {
    /// Creates a new exFAT filesystem driver.
    pub fn new() -> Self {
        Self
    }
}

impl Default for ExfatFsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver for ExfatFsDriver {
    fn name(&self) -> &'static str {
        "exfat"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for ExfatFsDriver {
    async fn construct(
        &self,
        _fs_id: u64,
        device: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        let Some(dev) = device else {
            warn!("Could not mount exfat with no block device");
            return Err(KernelError::InvalidValue);
        };
        let blk_sz = dev.block_size();
        if blk_sz == 0 {
            return Err(KernelError::InvalidValue);
        }
        let read_len = core::cmp::max(blk_sz, EXFAT_VBR_REGION_BYTES).next_multiple_of(blk_sz);
        let mut buf = vec![0u8; read_len];
        dev.read(0, &mut buf).await?;
        let _vbr = probe_exfat_vbr(&buf)?;
        // Full live BlockDevice-backed ExfatVolume mount bridge is tracked as a follow-up.
        Err(KernelError::NotSupported)
    }
}

/// VFS driver registering `"ceph"` backed by [`fs_ceph`].
pub struct CephFsDriver;

impl CephFsDriver {
    /// Creates a new CephFS (`ceph`) network filesystem driver.
    pub fn new() -> Self {
        Self
    }
}

impl Default for CephFsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver for CephFsDriver {
    fn name(&self) -> &'static str {
        "ceph"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for CephFsDriver {
    async fn construct(
        &self,
        _fs_id: u64,
        device: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        if device.is_some() {
            warn!("ceph is a network filesystem and does not accept a block device");
            return Err(KernelError::InvalidValue);
        }
        Err(KernelError::NotSupported)
    }
}

/// VFS driver registering `"nfs4"` backed by [`fs_nfs`].
pub struct Nfs4FsDriver;

impl Nfs4FsDriver {
    /// Creates a new NFSv4 (`nfs4`) network filesystem driver.
    pub fn new() -> Self {
        Self
    }
}

impl Default for Nfs4FsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver for Nfs4FsDriver {
    fn name(&self) -> &'static str {
        "nfs4"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for Nfs4FsDriver {
    async fn construct(
        &self,
        _fs_id: u64,
        device: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        if device.is_some() {
            warn!("nfs4 is a network filesystem and does not accept a block device");
            return Err(KernelError::InvalidValue);
        }
        Err(KernelError::NotSupported)
    }
}
